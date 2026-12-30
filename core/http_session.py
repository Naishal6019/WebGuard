"""Single-scope HTTP session with request budgets and observable server limits."""

import threading
import time
from urllib.parse import urlsplit

import requests

from core.validator import validate_target


class ScopedSession(requests.Session):
    def __init__(self, hostname, allow_local=False, allowed_hosts=None, request_limit=300, min_interval=0.1, max_response_bytes=1_500_000):
        super().__init__()
        self.hostname = hostname.lower().rstrip(".")
        self.allowed_hosts = {self.hostname}
        self.allowed_hosts.update(
            host.strip().lower().rstrip(".") for host in (allowed_hosts or []) if host and host.strip()
        )
        self.allow_local = allow_local
        self.request_limit = int(request_limit)
        self.min_interval = max(0.0, float(min_interval))
        self.max_response_bytes = max(1024, int(max_response_bytes))
        self.outbound_count = 0
        self.failure_count = 0
        self.failures = []
        self.last_failure = None
        self.status_counts = {}
        self.rate_limited = False
        self.retry_after = None
        self._last_request_at = 0.0
        self._request_lock = threading.Lock()
        self._cache_lock = threading.Lock()
        self._get_cache = {}
        self._max_cache_entries = 128
        # Environment proxy settings can route requests outside the intended network path.
        self.trust_env = False

    def cached_get(self, url, **kwargs):
        """Deduplicate identical read-only GET probes inside a single scan budget."""
        cache_eligible = not kwargs.get("headers") and not kwargs.get("params")
        allow_redirects = kwargs.get("allow_redirects", False)
        key = (url, bool(allow_redirects))
        if cache_eligible:
            with self._cache_lock:
                if key in self._get_cache:
                    return self._get_cache[key]
        response = self.get(url, **kwargs)
        if cache_eligible:
            with self._cache_lock:
                if len(self._get_cache) < self._max_cache_entries:
                    self._get_cache[key] = response
        return response

    def is_host_allowed(self, url):
        parsed = urlsplit(url)
        return parsed.scheme in ("http", "https") and (parsed.hostname or "").lower().rstrip(".") in self.allowed_hosts

    def _record_failure(self, kind, reason, url, status=None):
        self.failure_count += 1
        if len(self.failures) < 100:
            entry = {"kind": kind, "url": url.split("?", 1)[0], "reason": str(reason)[:200]}
            if status is not None:
                entry["status"] = status
            self.failures.append(entry)
            self.last_failure = entry
        else:
            self.last_failure = {"kind": kind, "url": url.split("?", 1)[0], "reason": str(reason)[:200]}

    def send(self, request, **kwargs):
        parsed = urlsplit(request.url)
        hostname = (parsed.hostname or "").lower().rstrip(".")
        if parsed.scheme not in ("http", "https") or not hostname:
            self._record_failure("invalid_url", "Unsupported request URL", request.url)
            raise requests.RequestException("Unsupported request URL")
        if hostname not in self.allowed_hosts:
            reason = f"Request outside the scan host approval: {hostname}"
            self._record_failure("scope_blocked", reason, request.url)
            raise requests.RequestException(reason)

        try:
            validate_target(request.url, allow_local=self.allow_local)
        except ValueError as exc:
            self._record_failure("target_validation", str(exc), request.url)
            raise requests.RequestException(str(exc)) from exc

        with self._request_lock:
            if self.rate_limited:
                reason = "Target returned HTTP 429; remaining requests were stopped to respect rate limits"
                self._record_failure("rate_limited", reason, request.url, status=429)
                raise requests.RequestException(reason)
            if self.outbound_count >= self.request_limit:
                reason = f"Scan request budget reached ({self.request_limit})"
                self._record_failure("request_budget", reason, request.url)
                raise requests.RequestException(reason)
            wait_for = self.min_interval - (time.monotonic() - self._last_request_at)
            if wait_for > 0:
                time.sleep(wait_for)
            self._last_request_at = time.monotonic()
            self.outbound_count += 1

        try:
            # Always stream at the transport boundary, then cache a bounded body
            # so downstream scanners cannot accidentally buffer an unbounded page.
            kwargs["stream"] = True
            response = super().send(request, **kwargs)
            body = response.raw.read(self.max_response_bytes + 1, decode_content=True)
            response._content = body[:self.max_response_bytes]
            response._content_consumed = True
            response._webguard_truncated = len(body) > self.max_response_bytes
            response.close()
        except Exception as exc:
            self._record_failure("network_or_read_error", str(exc), request.url)
            raise requests.RequestException(str(exc)) from exc

        status = int(response.status_code)
        self.status_counts[str(status)] = self.status_counts.get(str(status), 0) + 1
        if response._webguard_truncated:
            self._record_failure("response_truncated", f"Response exceeded {self.max_response_bytes} bytes and was truncated", request.url)
        if status == 429:
            self.rate_limited = True
            self.retry_after = response.headers.get("Retry-After")
            reason = "Target returned HTTP 429; remaining requests will be stopped"
            self._record_failure("rate_limited", reason, request.url, status=status)
        elif status == 403 or status >= 500:
            self._record_failure("http_status", f"Target returned HTTP {status}", request.url, status=status)
        return response
