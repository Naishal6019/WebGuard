"""Collect consistent, bounded execution metadata for scan checks."""

import threading
from time import perf_counter


class ScanCancelled(Exception):
    """Raised between checks when a local scan job is cancelled."""


class CheckRunner:
    def __init__(self, session=None, progress_callback=None, cancel_event=None, total_checks=22):
        self.session = session
        self.progress_callback = progress_callback
        self.cancel_event = cancel_event
        self.total_checks = total_checks
        self.checks = []
        self._lock = threading.Lock()

    def _check_cancelled(self):
        if self.cancel_event is not None and self.cancel_event.is_set():
            raise ScanCancelled("Scan cancelled by user")

    def publish(self, current=None):
        if self.progress_callback:
            with self._lock:
                completed = len(self.checks)
                summary = self._summary_unlocked()
            self.progress_callback({
                "completed_checks": completed,
                "total_checks": self.total_checks,
                "current_check": current,
                "coverage": summary,
            })

    def run(self, name, callback, fallback=None, diagnostics="complete"):
        self._check_cancelled()
        before = self.session.failure_count if self.session is not None else 0
        started = perf_counter()
        row = {"name": name, "diagnostics": diagnostics}
        try:
            value = callback()
            failure_count = (self.session.failure_count - before) if self.session is not None else 0
            last_failure = getattr(self.session, "last_failure", None) if self.session is not None else None
            failures = ([last_failure] if failure_count and last_failure else [])
            row.update({
                "status": "partial" if failure_count else "completed",
                "duration_ms": round((perf_counter() - started) * 1000),
                "request_failures": failure_count,
            })
            if failures:
                row["error"] = failures[0].get("reason", "One or more requests failed")
            with self._lock:
                self.checks.append(row)
            self.publish(name)
            return value
        except ScanCancelled:
            raise
        except Exception as exc:
            row.update({
                "status": "failed",
                "duration_ms": round((perf_counter() - started) * 1000),
                "request_failures": (self.session.failure_count - before) if self.session is not None else 0,
                "error": str(exc)[:240],
            })
            with self._lock:
                self.checks.append(row)
            self.publish(name)
            return fallback

    def skip(self, name, reason):
        self._check_cancelled()
        with self._lock:
            self.checks.append({
                "name": name,
                "status": "skipped",
                "duration_ms": 0,
                "request_failures": 0,
                "diagnostics": "complete",
                "error": reason,
            })
        self.publish(name)

    def _summary_unlocked(self):
        statuses = [check["status"] for check in self.checks]
        incomplete = any(status in ("partial", "failed") for status in statuses)
        limited = statuses.count("skipped") > 0
        return {
            "status": "incomplete" if incomplete else ("limited" if limited else "complete"),
            "checks": list(self.checks),
            "total": len(self.checks),
            "completed": statuses.count("completed"),
            "partial": statuses.count("partial"),
            "failed": statuses.count("failed"),
            "skipped": statuses.count("skipped"),
            "request_failures": sum(check.get("request_failures", 0) for check in self.checks),
            "note": "Completed means the check returned. Best-effort modules may suppress individual subrequest errors; inspect diagnostics and request failures.",
        }

    def summary(self):
        with self._lock:
            return self._summary_unlocked()
