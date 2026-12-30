import os
import uuid
import json
import ipaddress
import re
import queue
import threading
from urllib.parse import urlsplit
from datetime import datetime
from flask import (
    Flask,
    abort,
    render_template,
    request,
    flash,
    redirect,
    url_for,
    send_file,
    jsonify,
    Response,
    stream_with_context
)
from werkzeug.utils import secure_filename
from core.engine import run_webguard_scan
from core.pdf_generator import generate_pdf_report
from core.report_review import REVIEW_STATUSES, compare_findings
from core.sarif_exporter import export_to_sarif
from core.modules.subdomain_scanner import discover_subdomains
from core.modules.directory_discovery import discover_directories
from core.tool_adapters import discover_installed_tools, run_external_tool
from core.http_session import ScopedSession
from core.validator import normalize_allowed_hosts, validate_target
from core.wordlist_manager import (
    get_wordlist_catalog,
    WORDLIST_CHOICES,
    is_valid_wordlist_id,
    list_custom_wordlists,
    delete_custom_wordlist,
    wordlist_is_installed,
    parse_custom_entries,
)
from database import (
    init_db,
    save_scan,
    get_recent_scans,
    get_scan_by_id,
    get_scans_for_comparison,
    get_asset_inventory,
    get_finding_reviews,
    save_finding_review,
    delete_scan,
    save_recon_run,
    get_recon_runs,
    get_recon_run_by_id,
)

app = Flask(__name__)
ADAPTER_RUNS = threading.BoundedSemaphore(3)
IS_PRODUCTION = os.environ.get("APP_ENV", "development").lower() == "production"
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or (None if IS_PRODUCTION else "webguard-local-development-key")
if IS_PRODUCTION and not app.config["SECRET_KEY"]:
    raise RuntimeError("SECRET_KEY must be set when APP_ENV=production")
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = IS_PRODUCTION


@app.after_request
def add_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
    )
    if request.is_secure:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response

REPORT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports")
os.makedirs(REPORT_DIR, exist_ok=True)

# Initialize database
init_db()


@app.get("/healthz")
def healthz():
    """Local readiness/liveness probe for container healthchecks and monitoring."""
    from core.rules_loader import list_rule_packs
    from database import get_connection
    db_ok = True
    try:
        conn = get_connection()
        conn.execute("SELECT 1").fetchone()
        conn.close()
    except Exception:
        db_ok = False
    packs = list_rule_packs()
    invalid_packs = [p["file"] for p in packs if not p["valid"]]
    status = "ok" if (db_ok and not invalid_packs) else "degraded"
    return jsonify({
        "status": status,
        "database": "ok" if db_ok else "error",
        "rule_packs_total": len(packs),
        "rule_packs_invalid": invalid_packs,
    }), 200 if status == "ok" else 503


@app.errorhandler(400)
def handle_bad_request(err):
    if request.path.startswith("/api/"):
        return jsonify({"error": "Bad request", "detail": str(getattr(err, "description", ""))[:200]}), 400
    return err


@app.errorhandler(404)
def handle_not_found(err):
    if request.path.startswith("/api/"):
        return jsonify({"error": "Endpoint or resource not found"}), 404
    return err


@app.errorhandler(413)
def handle_payload_too_large(err):
    if request.path.startswith("/api/"):
        return jsonify({"error": "Uploaded payload exceeds the 5 MB limit"}), 413
    return "Uploaded payload exceeds the 5 MB limit.", 413


@app.errorhandler(500)
def handle_internal_error(err):
    if request.path.startswith("/api/"):
        return jsonify({"error": "Internal server error"}), 500
    return "Internal server error.", 500


@app.before_request
def require_local_client():
    """The app has no accounts; do not expose scans or reports to remote clients."""
    try:
        is_local = ipaddress.ip_address(request.remote_addr or '').is_loopback
    except ValueError:
        is_local = False
    if not is_local:
        return "WebGuard is available only from this computer.", 403
    host = (request.host or '').lower()
    try:
        hostname = urlsplit('//'+host).hostname
    except ValueError:
        hostname = None
    if hostname not in ('localhost', '127.0.0.1', '::1'):
        return "Use localhost or 127.0.0.1 to access WebGuard.", 403
    if request.method not in ('GET', 'HEAD', 'OPTIONS'):
        origin = request.headers.get('Origin')
        if request.headers.get('Sec-Fetch-Site') == 'cross-site':
            return "Cross-site requests are not allowed.", 403
        if origin:
            parsed_origin = urlsplit(origin)
            if parsed_origin.scheme not in ('http', 'https') or parsed_origin.netloc.lower() != host:
                return "Cross-site requests are not allowed.", 403


def _sse_response(work):
    """Run a scan on a worker thread and stream progress/result events to its local page."""
    events = queue.Queue()

    def publish(payload):
        events.put({"type": "update", "payload": payload})

    def run_worker():
        try:
            events.put({"type": "complete", "payload": work(publish)})
        except Exception as exc:
            events.put({"type": "error", "payload": {"message": str(exc)[:240]}})

    threading.Thread(target=run_worker, daemon=True, name="webguard-live-scan").start()

    @stream_with_context
    def generate():
        while True:
            try:
                event = events.get(timeout=12)
            except queue.Empty:
                yield ": keep-alive\n\n"
                continue
            yield "data: " + json.dumps(event, ensure_ascii=False, default=str) + "\n\n"
            if event["type"] in ("complete", "error"):
                break

    return Response(generate(), mimetype="text/event-stream", headers={
        "Cache-Control": "no-cache, no-transform",
        "X-Accel-Buffering": "no",
        "Connection": "keep-alive",
    })

@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "POST":
        target = request.form.get("url", "").strip()
        allow_local = request.form.get("allow_local") == "1"
        allowed_hosts = request.form.get("allowed_hosts", "")
        request_limit = request.form.get("request_limit", "300")
        min_interval = request.form.get("min_interval", "0.1")
        profile = request.form.get("profile", "standard")
        external_intel = request.form.get("external_intel") == "1"
        cve_lookup = request.form.get("cve_lookup") == "1"
        web_wordlist = request.form.get("web_wordlist", "auto")
        custom_wordlist = request.form.get("custom_wordlist", "")

        if not target:
            flash("Please enter a website URL to scan.", "error")
            return redirect(url_for("index"))

        try:
            scan_data = run_webguard_scan(
                target, allow_local=allow_local, allowed_hosts=allowed_hosts,
                request_limit=request_limit, min_interval=min_interval, profile=profile,
                external_intel=external_intel, cve_lookup=cve_lookup,
                web_wordlist=web_wordlist,
                custom_wordlist=custom_wordlist,
            )
            scan_id = str(uuid.uuid4())
            scan_data["id"] = scan_id
            scan_data["report_id"] = scan_id
            scan_data["scanned_at"] = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")

            # Persist to JSON file
            json_path = os.path.join(REPORT_DIR, f"{scan_id}.json")
            with open(json_path, "w", encoding="utf-8") as f:
                json.dump(scan_data, f, indent=2)

            # Persist to SQLite
            save_scan(scan_id, scan_data)

            return redirect(url_for("dashboard", scan_id=scan_id))

        except ValueError as val_err:
            flash(str(val_err), "error")
        except Exception as exc:
            flash(f"Scan failed: {str(exc)}", "error")

    recent_scans = get_recent_scans(limit=10)
    return render_template("index.html", recent_scans=recent_scans, wordlists=get_wordlist_catalog())


@app.post("/api/stream/scan")
def stream_website_scan():
    values = request.form
    target = values.get("url", "").strip()
    scan_id = str(uuid.uuid4())
    if not target:
        return jsonify({"error": "Enter a website URL."}), 400

    def work(publish):
        scan_data = run_webguard_scan(
            target,
            allow_local=values.get("allow_local") == "1",
            allowed_hosts=values.get("allowed_hosts", ""),
            request_limit=values.get("request_limit", "300"),
            min_interval=values.get("min_interval", "0.1"),
            profile=values.get("profile", "standard"),
            external_intel=values.get("external_intel") == "1",
            cve_lookup=values.get("cve_lookup") == "1",
            web_wordlist=values.get("web_wordlist", "auto"),
            custom_wordlist=values.get("custom_wordlist", ""),
            progress_callback=publish,
        )
        scan_data.update({
            "id": scan_id,
            "report_id": scan_id,
            "scanned_at": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        })
        with open(os.path.join(REPORT_DIR, f"{scan_id}.json"), "w", encoding="utf-8") as report_file:
            json.dump(scan_data, report_file, indent=2)
        save_scan(scan_id, scan_data)
        return {"redirect_url": f"/dashboard/{scan_id}", "score": scan_data.get("score"), "findings": len(scan_data.get("findings", []))}

    return _sse_response(work)


@app.post("/api/stream/directories")
def stream_directory_discovery():
    values = request.form

    def work(publish):
        target = values.get("url", "").strip()
        profile = values.get("profile", "standard")
        wordlist_id = values.get("wordlist_id", "auto")
        allow_local = values.get("allow_local") == "1"
        if profile not in ("quick", "standard", "deep"):
            raise ValueError("Choose a valid discovery profile.")
        if not is_valid_wordlist_id(wordlist_id, "discovery"):
            raise ValueError("Choose a valid web path wordlist.")
        if wordlist_id != "auto" and not wordlist_is_installed(wordlist_id):
            raise ValueError("Download or upload the selected wordlist before starting directory discovery.")
        request_limit = int(values.get("request_limit", "300"))
        if not 1 <= request_limit <= 5000:
            raise ValueError("Request ceiling must be between 1 and 5,000.")
        min_interval = float(values.get("min_interval", "0.1"))
        if not 0 <= min_interval <= 10:
            raise ValueError("Request delay must be between 0 and 10 seconds.")
        timeout = float(values.get("timeout", "6"))
        if not 0 < timeout <= 30:
            raise ValueError("Request timeout must be between 0 and 30 seconds.")
        target_url, parsed, resolved_ip = validate_target(target, allow_local=allow_local)
        allowed_hosts = normalize_allowed_hosts(values.get("allowed_hosts", ""))
        session = ScopedSession(parsed.hostname, allow_local=allow_local, allowed_hosts=allowed_hosts, request_limit=request_limit, min_interval=min_interval)
        session.headers.update({"User-Agent": "WebGuard-Directory-Discovery/2.2", "Accept": "text/html,*/*;q=0.8"})
        result = discover_directories(
            session, target_url, timeout=timeout, profile=profile, wordlist_id=wordlist_id,
            custom_entries=parse_custom_entries(values.get("custom_wordlist", ""), "discovery"),
            progress_callback=publish,
        )
        run_id = str(uuid.uuid4())
        result.update({"run_id": run_id, "resolved_ip": resolved_ip, "hostname": parsed.hostname, "allowed_hosts": sorted(session.allowed_hosts)})
        save_recon_run(run_id, "directories", target_url, result, summary_count=result.get("responses_found", 0))
        return result

    return _sse_response(work)


@app.post("/api/stream/subdomains")
def stream_subdomain_discovery():
    values = request.form
    domain = values.get("domain", "").strip()
    if not domain:
        return jsonify({"error": "Enter a root domain."}), 400

    def work(publish):
        result = discover_subdomains(
            domain,
            profile=values.get("profile", "standard"),
            use_passive=values.get("use_passive") == "1",
            wordlist_id=values.get("wordlist_id", "auto"),
            custom_wordlist=values.get("custom_wordlist", ""),
            progress_callback=publish,
        )
        run_id = str(uuid.uuid4())
        result["run_id"] = run_id
        save_recon_run(run_id, "subdomains", result.get("base_domain", domain), result, summary_count=result.get("active_count", 0))
        return result

    return _sse_response(work)


@app.get("/api/recon/runs")
def api_list_recon_runs():
    kind = request.args.get("kind")
    if kind and kind not in ("subdomains", "directories"):
        return jsonify({"error": "Invalid recon run kind"}), 400
    return jsonify({"runs": get_recon_runs(kind=kind, limit=50)})


@app.get("/api/recon/runs/<run_id>")
def api_get_recon_run(run_id):
    run = get_recon_run_by_id(run_id)
    if not run:
        return jsonify({"error": "Recon run not found"}), 404
    return jsonify(run)


@app.get("/api/wordlists/custom")
def api_list_custom_wordlists():
    kind = request.args.get("kind")
    if kind and kind not in ("discovery", "subdomains"):
        return jsonify({"error": "Invalid wordlist kind"}), 400
    return jsonify({"wordlists": list_custom_wordlists(kind=kind)})


@app.delete("/api/wordlists/custom/<kind>/<filename>")
def api_delete_custom_wordlist(kind, filename):
    if not delete_custom_wordlist(kind, filename):
        return jsonify({"error": "Custom wordlist not found"}), 404
    return jsonify({"status": "deleted", "kind": kind, "filename": filename})


@app.get("/tools")
def recon_tools():
    return render_template("recon_tools.html", recon_runs=get_recon_runs(limit=25), external_tools=discover_installed_tools(), wordlists=get_wordlist_catalog())


@app.get("/api/adapters")
def api_adapters():
    tools = discover_installed_tools()
    return jsonify({"tools": tools, "installed": sum(1 for tool in tools if tool["installed"]), "total": len(tools)})


@app.post("/api/adapters/<tool_id>/run")
def stream_external_adapter(tool_id):
    form = request.form.to_dict(flat=True)
    try:
        options = json.loads(form.pop("options_json", "{}"))
    except (TypeError, ValueError):
        return jsonify({"error": "Tool options were not valid JSON."}), 400
    if not isinstance(options, dict):
        return jsonify({"error": "Tool options must be an object."}), 400
    form["options"] = options
    form["allow_local"] = form.get("allow_local") == "1"

    def work(publish):
        if not ADAPTER_RUNS.acquire(blocking=False):
            raise ValueError("Three local adapter runs are already active. Wait for one to finish and try again.")
        try:
            result = run_external_tool(tool_id, form, progress_callback=publish)
            run_id = str(uuid.uuid4())
            result.update({"run_id": run_id, "target": form.get("target", "")})
            count = len(result.get("parsed", [])) if isinstance(result.get("parsed"), list) else 0
            save_recon_run(run_id, f"external:{tool_id}", form.get("target", ""), result, summary_count=count)
            return result
        finally:
            ADAPTER_RUNS.release()

    return _sse_response(work)


@app.post("/api/tools/dns")
def api_tool_dns():
    from core.modules.dns_scanner import audit_dns_security
    from core.modules.subdomain_scanner import clean_domain
    data = request.get_json(silent=True) or {}
    raw_domain = (data.get("domain") or "").strip()
    if not raw_domain:
        return jsonify({"error": "Enter a domain name."}), 400
    try:
        domain = clean_domain(raw_domain)
        findings, dns_data = audit_dns_security(domain, timeout=5)
        return jsonify({"status": "success", "domain": domain, "dns_data": dns_data, "findings": findings})
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.post("/api/tools/ports")
def api_tool_ports():
    from core.modules.port_scanner import scan_target_ports
    data = request.get_json(silent=True) or {}
    target = (data.get("target") or "").strip()
    profile = data.get("profile", "standard")
    port_range = (data.get("port_range") or "").strip() or None
    allow_local = data.get("allow_local", False) is True
    if not port_range and profile not in ("quick", "standard", "deep", "top1024", "full"):
        return jsonify({"error": "Profile must be quick, standard, deep, top1024, or full."}), 400
    try:
        _, parsed, resolved_ip = validate_target(target, allow_local=allow_local)
        timeout = 0.35 if (profile == "full" and not port_range) else 1.5
        workers = 120 if (profile in ("top1024", "full") and not port_range) else 40
        findings, open_ports = scan_target_ports(resolved_ip, max_workers=workers, timeout=timeout, profile=profile, port_range=port_range)
        return jsonify({
            "status": "success",
            "hostname": parsed.hostname,
            "resolved_ip": resolved_ip,
            "profile": "custom" if port_range else profile,
            "port_range": port_range,
            "open_count": len(open_ports),
            "open_ports": open_ports,
            "findings": findings,
        })
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 422


@app.post("/api/tools/tls")
def api_tool_tls():
    from core.modules.ssl_scanner import check_ssl_tls
    data = request.get_json(silent=True) or {}
    target = (data.get("target") or "").strip()
    allow_local = data.get("allow_local", False) is True
    try:
        _, parsed, resolved_ip = validate_target(target, allow_local=allow_local)
        port = parsed.port or 443
        findings, tls_info = check_ssl_tls(parsed.hostname, port=port, timeout=6)
        return jsonify({"status": "success", "hostname": parsed.hostname, "resolved_ip": resolved_ip, "port": port, "tls_info": tls_info, "findings": findings})
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 422


@app.post("/api/tools/vhosts")
def api_tool_vhosts():
    from core.modules.vhost_scanner import discover_vhosts
    data = request.get_json(silent=True) or {}
    target = (data.get("target") or "").strip()
    allow_local = data.get("allow_local", False) is True
    raw_prefixes = data.get("prefixes") or ""
    prefixes = [p.strip().lower() for p in raw_prefixes.replace(",", "\n").splitlines() if p.strip()] if isinstance(raw_prefixes, str) else None
    try:
        target_url, parsed, resolved_ip = validate_target(target, allow_local=allow_local)
        session = ScopedSession(parsed.hostname, allow_local=allow_local, request_limit=40, min_interval=0.05)
        findings, vhost_data = discover_vhosts(session, target_url, hostname=parsed.hostname, prefixes=prefixes or None, max_probes=24)
        return jsonify({"status": "success", "target": target_url, "resolved_ip": resolved_ip, "vhost_data": vhost_data, "findings": findings})
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 422


@app.post("/api/tools/params")
def api_tool_params():
    from core.modules.param_miner import mine_parameters
    data = request.get_json(silent=True) or {}
    target = (data.get("target") or "").strip()
    allow_local = data.get("allow_local", False) is True
    try:
        target_url, parsed, resolved_ip = validate_target(target, allow_local=allow_local)
        session = ScopedSession(parsed.hostname, allow_local=allow_local, request_limit=30, min_interval=0.05)
        findings, param_data = mine_parameters(session, target_url, max_probes=20)
        return jsonify({"status": "success", "target": target_url, "resolved_ip": resolved_ip, "param_data": param_data, "findings": findings})
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 422


@app.post("/api/tools/lookalike")
def api_tool_lookalike():
    from core.modules.lookalike_domains import check_lookalike_domains
    from core.modules.subdomain_scanner import clean_domain
    data = request.get_json(silent=True) or {}
    raw_domain = (data.get("domain") or "").strip()
    resolve = data.get("resolve", False) is True
    if not raw_domain:
        return jsonify({"error": "Enter a domain name."}), 400
    try:
        domain = clean_domain(raw_domain)
        return jsonify({"status": "success", **check_lookalike_domains(domain, resolve=resolve, max_variants=30)})
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.post("/api/tools/cidr")
def api_tool_cidr():
    from core.modules.cidr_calc import analyze_cidr
    data = request.get_json(silent=True) or {}
    cidr_input = (data.get("cidr") or "").strip()
    try:
        return jsonify({"status": "success", **analyze_cidr(cidr_input)})
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.post("/api/tools/lbd")
def api_tool_lbd():
    from core.modules.load_balancer_detector import detect_load_balancer
    data = request.get_json(silent=True) or {}
    target = (data.get("target") or "").strip()
    allow_local = data.get("allow_local", False) is True
    try:
        target_url, parsed, resolved_ip = validate_target(target, allow_local=allow_local)
        session = ScopedSession(parsed.hostname, allow_local=allow_local, request_limit=10, min_interval=0.1)
        result = detect_load_balancer(session, target_url, parsed.hostname, probes=3)
        return jsonify({"status": "success", "resolved_ip": resolved_ip, **result})
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 422


@app.post("/api/tools/cms")
def api_tool_cms():
    from core.modules.cms_scanner import scan_cms
    data = request.get_json(silent=True) or {}
    target = (data.get("target") or "").strip()
    allow_local = data.get("allow_local", False) is True
    try:
        target_url, parsed, resolved_ip = validate_target(target, allow_local=allow_local)
        session = ScopedSession(parsed.hostname, allow_local=allow_local, request_limit=20, min_interval=0.05)
        findings, cms_data = scan_cms(session, target_url)
        return jsonify({"status": "success", "target": target_url, "resolved_ip": resolved_ip, "cms_data": cms_data, "findings": findings})
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 422


@app.post("/api/tools/templates")
def api_tool_templates():
    from core.modules.template_runner import run_http_templates
    data = request.get_json(silent=True) or {}
    target = (data.get("target") or "").strip()
    allow_local = data.get("allow_local", False) is True
    try:
        target_url, parsed, resolved_ip = validate_target(target, allow_local=allow_local)
        session = ScopedSession(parsed.hostname, allow_local=allow_local, request_limit=30, min_interval=0.05)
        findings, template_data = run_http_templates(session, target_url)
        return jsonify({"status": "success", "target": target_url, "resolved_ip": resolved_ip, "template_data": template_data, "findings": findings})
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 422


@app.get("/api/rules")
def api_list_rules():
    """Return metadata for all editable JSON rule packs loaded dynamically."""
    from core.rules_loader import list_rule_packs
    return jsonify({"rule_packs": list_rule_packs()})


@app.post("/api/stream/batch")
def stream_batch_scan():
    values = request.form
    raw_targets = values.get("targets", "")
    target_list = [t.strip() for t in raw_targets.replace(",", "\n").splitlines() if t.strip()][:15]
    if not target_list:
        return jsonify({"error": "Enter at least one target URL."}), 400

    def work(publish):
        results = []
        for idx, target in enumerate(target_list, 1):
            publish({"kind": "batch_progress", "completed": idx - 1, "total": len(target_list), "current": target})
            try:
                data = run_webguard_scan(
                    target,
                    allow_local=values.get("allow_local") == "1",
                    allowed_hosts=values.get("allowed_hosts", ""),
                    request_limit=values.get("request_limit", "300"),
                    min_interval=values.get("min_interval", "0.1"),
                    profile=values.get("profile", "standard"),
                    external_intel=values.get("external_intel") == "1",
                    cve_lookup=values.get("cve_lookup") == "1",
                )
                scan_id = str(uuid.uuid4())
                data["id"] = scan_id
                data["scanned_at"] = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
                save_scan(scan_id, data)
                row = {"id": scan_id, "target": target, "score": data["score"], "grade": data["grade"], "critical": data["counts"]["Critical"], "high": data["counts"]["High"], "status": "Completed"}
            except Exception as exc:
                row = {"id": None, "target": target, "score": 0, "grade": "F", "critical": 0, "high": 0, "status": f"Failed: {str(exc)[:80]}"}
            results.append(row)
            publish({"kind": "batch_result", "completed": idx, "total": len(target_list), "item": row})
        return {"results": results}

    return _sse_response(work)

@app.route("/dashboard/<scan_id>")
def dashboard(scan_id):
    scan_data = get_scan_by_id(scan_id)
    saved_in_history = scan_data is not None
    if not saved_in_history:
        scan_data = load_legacy_report(scan_id)
    if not scan_data:
        flash("The requested scan report was not found.", "error")
        return redirect(url_for("index"))

    hostname = scan_data.get("hostname", "")
    history_trend = get_scans_for_comparison(hostname) if hostname else []

    return render_template(
        "dashboard.html",
        result=scan_data,
        scan_id=scan_id,
        history_trend=history_trend,
        saved_in_history=saved_in_history,
        review_statuses=REVIEW_STATUSES,
        finding_reviews=get_finding_reviews(scan_id) if saved_in_history else {},
    )

@app.route("/history")
def history():
    all_scans = get_recent_scans(limit=50)
    return render_template("history.html", scans=all_scans)


@app.get("/history/compare")
def compare_reports():
    scans = get_recent_scans(limit=50)
    baseline_id = request.args.get("baseline", "")
    comparison_id = request.args.get("comparison", "")
    rows = None
    error = None
    coverage = []
    coverage_checks = []
    if baseline_id and comparison_id:
        baseline, comparison = get_scan_by_id(baseline_id), get_scan_by_id(comparison_id)
        if not baseline or not comparison:
            error = "One of the selected reports could not be found."
        elif baseline_id == comparison_id:
            error = "Choose two different reports."
        elif not baseline.get("url") or baseline["url"] != comparison.get("url"):
            error = "Choose reports with the same recorded target URL."
        else:
            rows = compare_findings(baseline, comparison)
            coverage = [
                (label, (report.get("coverage") or {}).get("status") or "unrecorded")
                for label, report in [("Baseline", baseline), ("Comparison", comparison)]
            ]
            old_checks = {item.get("name"): item.get("status") for item in (baseline.get("coverage") or {}).get("checks", [])}
            new_checks = {item.get("name"): item.get("status") for item in (comparison.get("coverage") or {}).get("checks", [])}
            coverage_checks = [
                {"name": name, "baseline": old_checks.get(name, "unrecorded"), "comparison": new_checks.get(name, "unrecorded")}
                for name in sorted(old_checks.keys() | new_checks.keys())
            ]
    return render_template(
        "compare.html", scans=scans, baseline_id=baseline_id,
        comparison_id=comparison_id, rows=rows, error=error, coverage=coverage, coverage_checks=coverage_checks,
    ), 400 if error else 200


@app.post("/dashboard/<scan_id>/findings/<int:finding_index>/review")
def review_finding(scan_id, finding_index):
    report = get_scan_by_id(scan_id)
    if report is None or finding_index >= len(report.get("findings") or []):
        abort(404)
    status = request.form.get("status", "")
    owner = request.form.get("owner", "").strip()
    notes = request.form.get("notes", "").strip()
    if status not in REVIEW_STATUSES or len(owner) > 120 or len(notes) > 2000:
        abort(400, description="Choose a valid review status and keep the owner and notes within the limits.")
    if not save_finding_review(scan_id, finding_index, status, owner, notes):
        abort(404)
    flash("Finding review saved.", "info")
    return redirect(url_for("dashboard", scan_id=scan_id, _anchor=f"finding-{finding_index}"), code=303)


@app.get("/assets")
def assets():
    return render_template("assets.html", assets=get_asset_inventory())


@app.get("/toolbox")
def toolbox():
    return render_template("toolbox.html")


def legacy_report_path(scan_id):
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", scan_id):
        return None
    return os.path.join(REPORT_DIR, f"{scan_id}.json")


def load_legacy_report(scan_id):
    path = legacy_report_path(scan_id)
    if path is None:
        return None
    try:
        with open(path, encoding="utf-8") as report:
            data = json.load(report)
            return data if isinstance(data, dict) else None
    except (OSError, ValueError, RecursionError):
        return None

@app.route("/report/<scan_id>/pdf")
def export_pdf(scan_id):
    scan_data = get_scan_by_id(scan_id) or load_legacy_report(scan_id)
    if not scan_data:
        return "Scan report not found", 404

    pdf_stream = generate_pdf_report(scan_data)
    safe_hostname = scan_data.get("hostname", "target").replace(".", "_")
    filename = f"WebGuard_{safe_hostname}_{scan_id}.pdf"

    return send_file(
        pdf_stream,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=filename
    )

@app.route("/report/<scan_id>/json")
def export_json(scan_id):
    scan_data = get_scan_by_id(scan_id) or load_legacy_report(scan_id)
    if not scan_data:
        return jsonify({"error": "Report not found"}), 404

    return jsonify(scan_data)

@app.route("/report/<scan_id>/sarif")
def export_sarif(scan_id):
    scan_data = get_scan_by_id(scan_id) or load_legacy_report(scan_id)
    if not scan_data:
        return jsonify({"error": "Report not found"}), 404

    from core.sarif_exporter import export_to_sarif
    sarif_doc = export_to_sarif(scan_data)
    return jsonify(sarif_doc)

@app.route("/delete/<scan_id>", methods=["POST"])
def delete_scan_route(scan_id):
    delete_scan(scan_id)
    # Older scans may have a JSON copy that report routes can still read.
    json_path = legacy_report_path(scan_id)
    if json_path:
        try:
            os.remove(json_path)
        except FileNotFoundError:
            pass
    flash(f"Scan report {scan_id} was removed.", "info")
    return redirect(url_for("history"))

@app.route("/api/scan", methods=["POST"])
def api_scan():
    """REST API endpoint for programmatic DevSecOps scan execution."""
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({"error": "JSON request body must be an object"}), 400
    url = data.get("url", "").strip()
    allow_local = data.get("allow_local", False) is True
    allowed_hosts = data.get("allowed_hosts", [])

    if not url:
        return jsonify({"error": "Missing 'url' parameter"}), 400

    try:
        scan_data = run_webguard_scan(
            url, allow_local=allow_local, allowed_hosts=allowed_hosts,
            request_limit=data.get("request_limit", 300), min_interval=data.get("min_interval", 0.1),
            profile=data.get("profile", "standard"),
            external_intel=data.get("external_intel", False) is True,
            cve_lookup=data.get("cve_lookup", False) is True,
            web_wordlist=data.get("web_wordlist", "auto"),
            custom_wordlist=data.get("custom_wordlist", ""),
        )
        scan_id = str(uuid.uuid4())
        scan_data["id"] = scan_id
        scan_data["scanned_at"] = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
        save_scan(scan_id, scan_data)
        return jsonify({"status": "success", "scan_id": scan_id, "data": scan_data})
    except ValueError as val_err:
        return jsonify({"status": "error", "message": str(val_err)}), 422
    except Exception as exc:
        return jsonify({"status": "error", "message": str(exc)}), 500

@app.route("/subdomains", methods=["GET", "POST"])
def subdomains():
    results = None
    domain = ""
    if request.method == "POST":
        domain = request.form.get("domain", "").strip()
        profile = request.form.get("profile", "standard")
        wordlist_id = request.form.get("wordlist_id", "auto")
        custom_wordlist = request.form.get("custom_wordlist", "")
        use_passive = request.form.get("use_passive") == "1"
        if not domain:
            flash("Please enter a root domain (e.g. example.com).", "error")
        else:
            try:
                results = discover_subdomains(domain, profile=profile, use_passive=use_passive, wordlist_id=wordlist_id, custom_wordlist=custom_wordlist)
            except Exception as exc:
                flash(f"Subdomain enumeration failed: {str(exc)}", "error")

    return render_template("subdomains.html", results=results, domain=domain, profile=request.form.get("profile", "standard"), use_passive=request.form.get("use_passive") == "1", wordlists=get_wordlist_catalog(), wordlist_id=request.form.get("wordlist_id", "auto"), custom_wordlist=request.form.get("custom_wordlist", ""))


@app.route("/directories", methods=["GET", "POST"])
def directory_discovery():
    result = None
    target = ""
    selected_wordlist = "auto"
    custom_wordlist = ""
    profile = "standard"
    if request.method == "POST":
        target = request.form.get("url", "").strip()
        selected_wordlist = request.form.get("wordlist_id", "auto")
        custom_wordlist = request.form.get("custom_wordlist", "")
        profile = request.form.get("profile", "standard")
        allow_local = request.form.get("allow_local") == "1"
        try:
            if profile not in ("quick", "standard", "deep"):
                raise ValueError("Choose a valid discovery profile.")
            if not is_valid_wordlist_id(selected_wordlist, "discovery"):
                raise ValueError("Choose a valid web path wordlist.")
            if selected_wordlist != "auto" and not wordlist_is_installed(selected_wordlist):
                raise ValueError("Download or upload the selected wordlist before starting directory discovery.")
            request_limit = int(request.form.get("request_limit", "300"))
            if not 1 <= request_limit <= 5000:
                raise ValueError("Request ceiling must be between 1 and 5,000.")
            min_interval = float(request.form.get("min_interval", "0.1"))
            if not 0 <= min_interval <= 10:
                raise ValueError("Request delay must be between 0 and 10 seconds.")
            timeout = float(request.form.get("timeout", "6"))
            if not 0 < timeout <= 30:
                raise ValueError("Request timeout must be between 0 and 30 seconds.")

            target_url, parsed, resolved_ip = validate_target(target, allow_local=allow_local)
            allowed_hosts = normalize_allowed_hosts(request.form.get("allowed_hosts", ""))
            session = ScopedSession(
                parsed.hostname,
                allow_local=allow_local,
                allowed_hosts=allowed_hosts,
                request_limit=request_limit,
                min_interval=min_interval,
            )
            session.headers.update({"User-Agent": "WebGuard-Directory-Discovery/2.1", "Accept": "text/html,*/*;q=0.8"})
            result = discover_directories(
                session, target_url, timeout=timeout, profile=profile,
                wordlist_id=selected_wordlist,
                custom_entries=parse_custom_entries(custom_wordlist, "discovery"),
            )
            result.update({"resolved_ip": resolved_ip, "hostname": parsed.hostname, "allowed_hosts": sorted(session.allowed_hosts)})
        except (TypeError, ValueError) as exc:
            flash(str(exc), "error")
        except Exception as exc:
            flash(f"Directory discovery failed: {str(exc)[:180]}", "error")

    return render_template(
        "directory_discovery.html", result=result, target=target, profile=profile,
        wordlists=get_wordlist_catalog(), wordlist_id=selected_wordlist,
        custom_wordlist=custom_wordlist,
    )

@app.route("/api/subdomains", methods=["POST"])
def api_subdomains():
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({"error": "JSON request body must be an object"}), 400
    domain = data.get("domain", "").strip()
    profile = data.get("profile", "standard")
    use_passive = data.get("use_passive", False) is True
    wordlist_id = data.get("wordlist_id", "auto")
    custom_wordlist = data.get("custom_wordlist", "")
    if not domain:
        return jsonify({"error": "Missing 'domain' parameter"}), 400
    try:
        results = discover_subdomains(domain, profile=profile, use_passive=use_passive, wordlist_id=wordlist_id, custom_wordlist=custom_wordlist)
        return jsonify({"status": "success", "data": results})
    except ValueError as exc:
        return jsonify({"status": "error", "message": str(exc)}), 400
    except Exception as exc:
        return jsonify({"status": "error", "message": str(exc)}), 500

@app.route("/docs/pdf")
def download_documentation_pdf():
    pdf_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "WebGuard_Operator_Guide.pdf")
    if not os.path.isfile(pdf_path):
        import generate_documentation_pdf
        generate_documentation_pdf.build_pdf()
    return send_file(
        pdf_path,
        mimetype="application/pdf",
        as_attachment=True,
        download_name="WebGuard_Operator_Guide.pdf"
    )

@app.route("/api/wordlists/sync", methods=["POST"])
def api_sync_wordlists():
    """Fetch selected known wordlists from fixed GitHub raw URLs."""
    from core.wordlist_manager import sync_github_wordlists
    try:
        data = request.get_json(silent=True) or {}
        if not isinstance(data, dict):
            return jsonify({"status": "error", "message": "JSON request body must be an object"}), 400
        list_ids = data.get("list_ids")
        if list_ids is not None and (not isinstance(list_ids, list) or any(not isinstance(item, str) for item in list_ids)):
            return jsonify({"status": "error", "message": "list_ids must be an array of known wordlist IDs"}), 400
        if list_ids is not None and any(item not in WORDLIST_CHOICES for item in list_ids):
            return jsonify({"status": "error", "message": "Unknown wordlist ID"}), 400
        results = sync_github_wordlists(list_ids=list_ids)
        return jsonify({"status": "success", "results": results})
    except Exception as exc:
        return jsonify({"status": "error", "message": str(exc)}), 500

@app.route("/api/wordlists/upload", methods=["POST"])
def api_upload_wordlist():
    """Accepts user-uploaded custom wordlist files for bespoke pentesting engagements."""
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded"}), 400
    f = request.files["file"]
    safe_name = secure_filename(f.filename or "")
    if not safe_name or not safe_name.lower().endswith(".txt"):
        return jsonify({"error": "Only .txt wordlist files are accepted"}), 400

    kind = request.form.get('kind', 'discovery')
    if kind not in ('discovery', 'subdomains'):
        return jsonify({"error": "Choose a valid wordlist category"}), 400
    custom_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "wordlists", "custom", kind)
    os.makedirs(custom_dir, exist_ok=True)
    save_path = os.path.join(custom_dir, safe_name)
    f.save(save_path)

    # Count lines
    with open(save_path, "r", encoding="utf-8", errors="ignore") as saved:
        lines = len(saved.read().splitlines())

    return jsonify({"status": "success", "filename": safe_name, "entries": lines})

@app.route("/batch", methods=["GET", "POST"])
def batch_scan():
    """Evaluates multiple target domains in a single batch assessment."""
    batch_results = []
    if request.method == "POST":
        raw_targets = request.form.get("targets", "")
        allow_local = request.form.get("allow_local") == "1"
        allowed_hosts = request.form.get("allowed_hosts", "")
        request_limit = request.form.get("request_limit", "300")
        min_interval = request.form.get("min_interval", "0.1")
        profile = request.form.get("profile", "standard")
        external_intel = request.form.get("external_intel") == "1"
        cve_lookup = request.form.get("cve_lookup") == "1"
        target_list = [t.strip() for t in raw_targets.replace(",", "\n").splitlines() if t.strip()]

        for target in target_list[:15]:  # Safety cap per batch
            try:
                data = run_webguard_scan(
                    target, allow_local=allow_local, allowed_hosts=allowed_hosts,
                    request_limit=request_limit, min_interval=min_interval, profile=profile,
                    external_intel=external_intel, cve_lookup=cve_lookup,
                )
                scan_id = str(uuid.uuid4())
                data["id"] = scan_id
                data["scanned_at"] = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
                save_scan(scan_id, data)
                batch_results.append({
                    "id": scan_id,
                    "target": target,
                    "score": data["score"],
                    "grade": data["grade"],
                    "critical": data["counts"]["Critical"],
                    "high": data["counts"]["High"],
                    "status": "Completed"
                })
            except Exception as exc:
                batch_results.append({
                    "id": None,
                    "target": target,
                    "score": 0,
                    "grade": "F",
                    "critical": 0,
                    "high": 0,
                    "status": f"Failed: {str(exc)[:50]}"
                })

    return render_template("history.html", scans=get_recent_scans(limit=50), batch_results=batch_results)

if __name__ == "__main__":
    import sys
    import argparse
    from core.scoring import should_fail_pipeline

    parser = argparse.ArgumentParser(description="WebGuard standalone web reconnaissance and enumeration")
    parser.add_argument("--cli", action="store_true", help="Run WebGuard in headless CI/CD DevSecOps CLI mode")
    parser.add_argument("--url", type=str, help="Target URL to assess (e.g. https://example.com)")
    parser.add_argument("--sarif", type=str, help="Output file path for OASIS SARIF v2.1.0 report")
    parser.add_argument("--json", dest="json_out", type=str, help="Output file path for JSON report")
    parser.add_argument("--pdf", type=str, help="Output file path for executive PDF audit report")
    parser.add_argument("--allow-local", action="store_true", help="Allow private / RFC 1918 addresses")
    parser.add_argument("--fail-on", choices=("none", "Critical", "High", "Medium", "Low"), default="Critical",
                        help="Exit with status 2 when findings meet this severity threshold (default: Critical)")
    parser.add_argument("--timeout", type=float, default=6.0, help="Per-request timeout in seconds (default: 6)")
    parser.add_argument("--allow-host", action="append", default=[], metavar="HOST", help="Approve an exact redirect host; repeat for multiple hosts")
    parser.add_argument("--request-limit", type=int, default=300, help="Maximum outbound requests to approved scan hosts (default: 300)")
    parser.add_argument("--min-interval", type=float, default=0.1, help="Minimum seconds between requests to approved hosts (default: 0.1)")
    parser.add_argument("--profile", choices=("quick", "standard", "deep"), default="standard", help="Recon and path discovery depth (default: standard)")
    parser.add_argument("--web-wordlist", choices=("auto", *(key for key, info in WORDLIST_CHOICES.items() if info["kind"] == "discovery")), default="auto", help="Purpose-specific web/API path wordlist")
    parser.add_argument("--external-intel", action="store_true", help="Send target IP/domain to third-party ASN and archive lookup services")
    parser.add_argument("--cve-lookup", action="store_true", help="Query NVD using an exact product CPE/version exposed in response headers")

    args = parser.parse_args()

    if args.cli:
        if not args.url:
            print("[!] Error: --url is required when running in CLI mode.")
            sys.exit(1)
        if args.timeout <= 0:
            print("[!] --timeout must be greater than zero.")
            sys.exit(1)

        print(f"[*] Initializing WebGuard Assessment against: {args.url}")
        try:
            scan_data = run_webguard_scan(
                args.url, allow_local=args.allow_local, timeout=args.timeout,
                allowed_hosts=args.allow_host, request_limit=args.request_limit, min_interval=args.min_interval,
                profile=args.profile, external_intel=args.external_intel, cve_lookup=args.cve_lookup,
                web_wordlist=args.web_wordlist,
            )
            print(f"[+] Security Score: {scan_data['score']}/100 (Grade {scan_data['grade']})")
            print(f"[+] Findings Breakdown: {scan_data['counts']}")

            if args.sarif:
                from core.sarif_exporter import export_to_sarif
                sarif_doc = export_to_sarif(scan_data)
                with open(args.sarif, "w", encoding="utf-8") as f:
                    json.dump(sarif_doc, f, indent=2)
                print(f"[+] Exported SARIF report to: {args.sarif}")

            if args.json_out:
                with open(args.json_out, "w", encoding="utf-8") as f:
                    json.dump(scan_data, f, indent=2)
                print(f"[+] Exported JSON report to: {args.json_out}")

            if args.pdf:
                pdf_stream = generate_pdf_report(scan_data)
                with open(args.pdf, "wb") as f:
                    f.write(pdf_stream.getvalue())
                print(f"[+] Exported PDF report to: {args.pdf}")

            if should_fail_pipeline(scan_data["counts"], args.fail_on):
                print(f"[!] CI failure: findings meet the configured {args.fail_on} threshold.")
                sys.exit(2)
            sys.exit(0)

        except Exception as exc:
            print(f"[!] Scan Execution Failed: {str(exc)}")
            sys.exit(1)
    else:
        app.run(
            debug=os.environ.get("FLASK_DEBUG", "0") == "1" and not IS_PRODUCTION,
            host=os.environ.get("HOST", "127.0.0.1"),
            port=int(os.environ.get("PORT", "5000")),
        )
