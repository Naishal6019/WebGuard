"""Allowlisted adapters for optional local recon and inventory command-line tools."""

import codecs
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import signal
from urllib.parse import urlsplit
from bs4 import BeautifulSoup

from core.modules.subdomain_scanner import clean_domain
from core.rules_loader import load_rule_pack
from core.validator import validate_target
from core.wordlist_manager import (
    WORDLIST_CHOICES,
    WORDLISTS_BASE_DIR,
    get_directory_wordlist,
    get_subdomain_wordlist,
    is_valid_wordlist_id,
    parse_custom_entries,
    wordlist_is_installed,
)

REGISTRY_FILE = "external_tools.json"
MAX_OUTPUT_BYTES = 750_000
MAX_OPTIONS = 32
_binary_cache = {}
_binary_cache_lock = threading.Lock()


def get_registry():
    """Return the bundled registry, rejecting malformed top-level data."""
    registry = load_rule_pack(REGISTRY_FILE, default={})
    return registry if isinstance(registry, dict) else {}


def _resolve_binary(spec):
    tool_name = spec.get("binary", "")
    binary_candidates = []
    system_binary = shutil.which(tool_name)
    if system_binary:
        binary_candidates.append(system_binary)
    project_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    local_dirs = [os.path.join(project_dir, env_name, "Scripts" if os.name == "nt" else "bin") for env_name in (".tool-venv", ".fierce-venv")]
    if os.name == "nt":
        local_dirs.append(os.path.join(project_dir, "tools", "windows-x64"))
    for local_dir in local_dirs:
        local_binary = shutil.which(tool_name, path=local_dir)
        if local_binary and os.path.normcase(local_binary) not in {os.path.normcase(item) for item in binary_candidates}:
            binary_candidates.append(local_binary)
    if not binary_candidates:
        return None, "Binary not found on PATH."
    check = spec.get("version_check")
    if not isinstance(check, dict):
        return binary_candidates[0], None
    mismatch = False
    for binary in binary_candidates:
        cache_key = (binary, json.dumps(check, sort_keys=True))
        with _binary_cache_lock:
            cached = _binary_cache.get(cache_key)
        if cached is not None:
            if cached[0]:
                return cached
            mismatch = True
            continue
        try:
            completed = subprocess.run(
                [binary, *check.get("args", [])], shell=False, capture_output=True,
                timeout=3, check=False, encoding="utf-8", errors="replace",
            )
            version_text = (completed.stdout + "\n" + completed.stderr).lower()[:4096]
            valid = completed.returncode == 0 and str(check.get("contains", "")).lower() in version_text
            result = (binary, None) if valid else (None, "A binary with this name exists, but it does not identify as the supported tool.")
        except (OSError, subprocess.TimeoutExpired):
            result = (None, "Could not verify the installed binary signature.")
        with _binary_cache_lock:
            _binary_cache[cache_key] = result
        if result[0]:
            return result
        mismatch = True
    return None, "A binary with this name exists, but it does not identify as the supported tool." if mismatch else "Could not verify the installed binary signature."


def discover_installed_tools():
    """Report availability without leaking local executable paths."""
    result = []
    for tool_id, spec in get_registry().items():
        executable, availability_note = _resolve_binary(spec) if isinstance(spec, dict) else (None, "Invalid registry entry.")
        result.append({
            "id": tool_id,
            "label": spec.get("label", tool_id),
            "category": spec.get("category", "Other"),
            "binary": spec.get("binary", ""),
            "installed": bool(executable),
            "availability_note": availability_note,
            "platform": spec.get("platform", "Platform not documented"),
            "target_type": spec.get("target_type", "url"),
            "timeout": spec.get("timeout", 60),
            "fallback": spec.get("fallback"),
            "wordlist_kind": spec.get("wordlist_kind"),
            "options": [
                {"name": name, **option}
                for name, option in (spec.get("options") or {}).items()
                if isinstance(option, dict)
            ],
        })
    return result


def _validated_target(raw_target, target_type, allow_local=False):
    if not isinstance(raw_target, str) or not raw_target.strip():
        raise ValueError("Enter a target first.")
    if target_type == "domain":
        return clean_domain(raw_target)
    normalized, parsed, _ = validate_target(raw_target, allow_local=allow_local)
    if target_type == "url":
        return normalized
    if target_type == "host":
        return parsed.hostname
    if target_type == "hostport":
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
        return f"{host}:{port}"
    raise ValueError("This adapter has an unsupported target type.")


def _validated_options(spec, provided):
    if not isinstance(provided, dict) or len(provided) > MAX_OPTIONS:
        raise ValueError("Options must be a small object of named values.")
    definitions = spec.get("options") or {}
    unknown = set(provided) - set(definitions)
    if unknown:
        raise ValueError("Unsupported option(s): " + ", ".join(sorted(unknown)))
    values = {}
    for name, definition in definitions.items():
        raw = provided.get(name, definition.get("default"))
        kind = definition.get("type")
        if kind == "bool":
            if not isinstance(raw, bool):
                raise ValueError(f"{name} must be true or false.")
            values[name] = raw
        elif kind == "int":
            if isinstance(raw, bool):
                raise ValueError(f"{name} must be a number.")
            try:
                number = int(raw)
            except (TypeError, ValueError):
                raise ValueError(f"{name} must be a number.")
            if not definition.get("min", 0) <= number <= definition.get("max", 100):
                raise ValueError(f"{name} must be between {definition.get('min')} and {definition.get('max')}.")
            values[name] = number
        elif kind == "enum":
            choices = definition.get("choices", [])
            if raw not in choices:
                raise ValueError(f"Choose a valid value for {name}.")
            values[name] = raw
        elif kind in ("duration_ms", "fixed"):
            if kind == "duration_ms":
                try:
                    number = int(raw)
                except (TypeError, ValueError):
                    raise ValueError(f"{name} must be a number.")
                if not definition.get("min", 0) <= number <= definition.get("max", 10000):
                    raise ValueError(f"{name} is outside its allowed range.")
                values[name] = number
            else:
                values[name] = bool(raw)
        else:
            raise ValueError(f"The registry has an unsupported option type for {name}.")
    return values


def _wordlist_file(spec, values):
    kind = spec.get("wordlist_kind")
    if not kind:
        return None, None, 0
    if kind not in ("discovery", "subdomains"):
        raise ValueError("Invalid wordlist kind in tool registry.")
    list_id = values.get("wordlist_id", "auto")
    profile = values.get("profile", "standard")
    custom_entries = parse_custom_entries(values.get("custom_wordlist", ""), kind)
    if profile not in ("quick", "standard", "deep"):
        raise ValueError("Choose a valid wordlist profile.")
    if list_id != "auto":
        if not is_valid_wordlist_id(list_id, kind):
            raise ValueError("The selected wordlist does not match this tool.")
        if not wordlist_is_installed(list_id):
            raise ValueError("Download or upload the selected wordlist in WebGuard’s Wordlist Library first.")
    if kind == "discovery":
        entries = get_directory_wordlist(profile=profile, list_id=list_id, custom_entries=custom_entries)
    else:
        wordlist_profile = "extended" if profile == "deep" else profile
        entries = get_subdomain_wordlist(profile=wordlist_profile, list_id=list_id, custom_entries=custom_entries)
        cap = {"quick": 60, "standard": 250, "deep": 500}[profile]
        entries = entries[:cap]
    if not entries:
        raise ValueError("The selected wordlist produced no valid entries.")
    directory = os.path.join(WORDLISTS_BASE_DIR, "adapter_runs")
    os.makedirs(directory, exist_ok=True)
    handle = tempfile.NamedTemporaryFile("w", encoding="utf-8", newline="\n", suffix=".txt", prefix="webguard-", dir=directory, delete=False)
    try:
        handle.write("\n".join(entries) + "\n")
    finally:
        handle.close()
    return handle.name, list_id, len(entries)


def _build_argv(tool_id, spec, target, options, wordlist_path, run_dir):
    argv = list(spec.get("base_args", []))
    position = spec.get("target_position", "positional")
    if position == "after_base":
        argv.append(target)
    elif position == "positional":
        argv.append(target)
    elif position == "after_target_flag":
        argv.extend([spec["target_flag"], target + spec.get("target_suffix", "")])
    elif position == "url_then_wordlist":
        argv.append(target)
    elif position == "stdin":
        pass
    else:
        raise ValueError("Invalid target position in tool registry.")

    if tool_id == "katana":
        parsed_target = urlsplit(target)
        host = re.escape(parsed_target.hostname or "")
        port = f"(?::{parsed_target.port})?" if parsed_target.port else "(?::(?:80|443))?"
        argv.extend(["-cs", f"^https?://{host}{port}(?:/|$)"])
    if tool_id == "amass_passive":
        argv.extend(["-dir", run_dir])

    if wordlist_path:
        flag = spec.get("wordlist_flag")
        if flag == "positional_wordlist":
            argv.append(wordlist_path)
        elif isinstance(flag, str):
            argv.extend([flag, wordlist_path])
        else:
            raise ValueError("Invalid wordlist argument in tool registry.")

    for name, definition in (spec.get("options") or {}).items():
        value = options[name]
        kind = definition["type"]
        flag = definition.get("flag")
        if kind == "bool":
            if value:
                argv.append(flag)
        elif kind == "int":
            argv.extend([flag, str(value)])
        elif kind == "enum":
            if flag == "@TYPE@":
                argv.append(str(value))
            else:
                argv.extend([flag, str(value)])
        elif kind == "duration_ms":
            argv.extend([flag, f"{value}ms"])
        elif kind == "fixed" and value:
            argv.extend([flag, str(definition["value"])])
    return argv


def _parse_output(text, parser):
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if parser == "json":
        try:
            parsed = json.loads(text)
        except (ValueError, TypeError):
            parsed = {"parse_error": "Tool output was not valid JSON", "lines": lines[:2000]}
        return parsed
    if parser == "jsonl_or_lines":
        parsed = []
        for line in lines:
            try:
                parsed.append(json.loads(line))
            except ValueError:
                parsed.append(line)
        return parsed
    if parser == "lines":
        return lines
    return text


def _stop_process_tree(process):
    if process.poll() is not None:
        return
    if os.name == "nt":
        taskkill = shutil.which("taskkill")
        if taskkill:
            try:
                subprocess.run([taskkill, "/PID", str(process.pid), "/T", "/F"], shell=False, capture_output=True, timeout=5, check=False)
            except (OSError, subprocess.TimeoutExpired):
                pass
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except OSError:
            pass
    if process.poll() is None:
        process.kill()


def _native_fallback(module_name, target, payload, progress_callback=None):
    """Use only native modules with a concrete, bounded equivalent implementation."""
    profile = payload.get("profile", "standard")
    if module_name == "subdomain_scanner":
        from core.modules.subdomain_scanner import discover_subdomains
        if progress_callback:
            progress_callback({"kind": "adapter_progress", "message": "Using WebGuard native subdomain discovery"})
        return discover_subdomains(
            target, profile=profile, use_passive=False,
            wordlist_id=payload.get("wordlist_id", "auto"),
            custom_wordlist=payload.get("custom_wordlist", ""),
            progress_callback=progress_callback,
        )
    if module_name == "directory_discovery":
        from core.http_session import ScopedSession
        from core.modules.directory_discovery import discover_directories
        normalized, parsed, resolved_ip = validate_target(target, allow_local=payload.get("allow_local") is True)
        session = ScopedSession(parsed.hostname, allow_local=payload.get("allow_local") is True, request_limit=300, min_interval=0.1)
        session.headers.update({"User-Agent": "WebGuard-Native-Adapter/1.0", "Accept": "text/html,*/*;q=0.8"})
        data = discover_directories(
            session, normalized, timeout=6, profile=profile,
            wordlist_id=payload.get("wordlist_id", "auto"),
            custom_entries=parse_custom_entries(payload.get("custom_wordlist", ""), "discovery"),
            progress_callback=progress_callback,
        )
        data["resolved_ip"] = resolved_ip
        return data
    if module_name == "dns_scanner":
        from core.modules.dns_scanner import audit_dns_security
        findings, dns_data = audit_dns_security(clean_domain(target))
        return {"findings": findings, "data": dns_data}
    if module_name == "port_scanner":
        from core.modules.port_scanner import scan_target_ports
        findings, open_ports = scan_target_ports(target, max_workers=8, timeout=1.5, profile=profile)
        return {"findings": findings, "open_ports": open_ports}
    if module_name == "ssl_scanner":
        from core.modules.ssl_scanner import check_ssl_tls
        normalized, parsed, _ = validate_target(target, allow_local=payload.get("allow_local") is True)
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        findings, tls_data = check_ssl_tls(parsed.hostname, port=port, timeout=6)
        return {"findings": findings, "tls": tls_data}
    if module_name == "waf_detector":
        from core.http_session import ScopedSession
        from core.modules.waf_detector import detect_waf
        normalized, parsed, _ = validate_target(target, allow_local=payload.get("allow_local") is True)
        session = ScopedSession(parsed.hostname, allow_local=payload.get("allow_local") is True, request_limit=5, min_interval=0.1)
        session.headers.update({"User-Agent": "WebGuard-Native-Adapter/1.0"})
        response = session.get(normalized, timeout=8, allow_redirects=False, stream=True)
        try:
            info = detect_waf(response)
            return {"status_code": response.status_code, "waf": info}
        finally:
            response.close()
    if module_name == "recon_scanner":
        from core.http_session import ScopedSession
        from core.modules.recon_scanner import scan_recon
        normalized, parsed, _ = validate_target(target, allow_local=payload.get("allow_local") is True)
        session = ScopedSession(parsed.hostname, allow_local=payload.get("allow_local") is True, request_limit=15, min_interval=0.1)
        session.headers.update({"User-Agent": "WebGuard-Native-Adapter/1.0"})
        response = session.get(normalized, timeout=8, allow_redirects=False, stream=True)
        try:
            body = response.content[:1_000_000].decode("utf-8", "replace")
            soup = BeautifulSoup(body, "html.parser")
            findings, data = scan_recon(session, normalized, response, soup, is_https=normalized.startswith("https://"), timeout=6)
            return {"status_code": response.status_code, "findings": findings, "recon": data}
        finally:
            response.close()
    if module_name == "crawler_scanner":
        from core.http_session import ScopedSession
        from core.modules.crawler_scanner import crawl_and_map_endpoints
        normalized, parsed, _ = validate_target(target, allow_local=payload.get("allow_local") is True)
        session = ScopedSession(parsed.hostname, allow_local=payload.get("allow_local") is True, request_limit=30, min_interval=0.15)
        response = session.get(normalized, timeout=8, allow_redirects=False)
        try:
            findings, data = crawl_and_map_endpoints(session, normalized, response.text, max_crawl_pages=10, timeout=5)
            return {"findings": findings, "crawl": data}
        finally:
            response.close()
    if module_name == "vhost_scanner":
        from core.http_session import ScopedSession
        from core.modules.vhost_scanner import discover_vhosts
        normalized, parsed, _ = validate_target(target, allow_local=payload.get("allow_local") is True)
        session = ScopedSession(parsed.hostname, allow_local=payload.get("allow_local") is True, request_limit=30, min_interval=0.15)
        prefixes = parse_custom_entries(payload.get("custom_wordlist", ""), "subdomains")
        if not prefixes:
            prefixes = ["www", "api", "dev", "staging", "admin", "portal", "test", "vpn"]
        findings, results = discover_vhosts(session, normalized, hostname=parsed.hostname, prefixes=prefixes[:30], timeout=5, max_probes=30)
        return {"findings": findings, "virtual_hosts": results}
    if module_name == "lookalike_domains":
        from core.modules.lookalike_domains import check_lookalike_domains
        return check_lookalike_domains(clean_domain(target), resolve=False, max_variants=40)
    return None


def run_external_tool(tool_id, payload, progress_callback=None):
    """Execute one registry adapter with validated argv and bounded output/time."""
    if not isinstance(payload, dict):
        raise ValueError("Invalid adapter request.")
    registry = get_registry()
    spec = registry.get(tool_id)
    if not isinstance(spec, dict):
        raise ValueError("Unknown tool adapter.")
    allow_local = payload.get("allow_local") is True
    target = _validated_target(payload.get("target", ""), spec.get("target_type"), allow_local=allow_local)
    option_values = _validated_options(spec, payload.get("options", {}))
    binary, availability_note = _resolve_binary(spec)
    if not binary:
        fallback_data = _native_fallback(spec.get("fallback"), target, payload, progress_callback)
        if fallback_data is not None:
            supplied = 0
            if isinstance(fallback_data, dict):
                supplied = fallback_data.get("wordlist_entries_used", fallback_data.get("paths_included", fallback_data.get("paths_checked", 0)))
            return {"status": "complete", "engine": "native_fallback", "tool": tool_id, "fallback": spec.get("fallback"), "target": target, "parsed": fallback_data, "wordlist_id": payload.get("wordlist_id", "auto"), "wordlist_entries_supplied": supplied}
        return {"status": "unavailable", "engine": "not_installed", "tool": tool_id, "binary": spec.get("binary"), "fallback": spec.get("fallback"), "message": availability_note or "This binary is not installed or is not on PATH."}
    wordlist_path = None
    list_id = None
    wordlist_entries = 0
    if spec.get("wordlist_kind"):
        wordlist_path, list_id, wordlist_entries = _wordlist_file(spec, payload)
    created_temp = wordlist_path if spec.get("wordlist_kind") else None
    tool_root = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".tool-venv")
    work_root = os.path.join(tool_root, "adapter-work")
    os.makedirs(work_root, exist_ok=True)
    run_dir = tempfile.mkdtemp(prefix="run-", dir=work_root)
    local_appdata = os.path.join(run_dir, "local-appdata")
    local_data = os.path.join(run_dir, "local-data")
    os.makedirs(local_appdata, exist_ok=True)
    os.makedirs(local_data, exist_ok=True)
    output = {"stdout": bytearray(), "stderr": bytearray()}
    total_read = {"stdout": 0, "stderr": 0}
    output_lock = threading.Lock()

    def on_stream(name, pipe):
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        try:
            while True:
                chunk = pipe.read(4096)
                if not chunk:
                    break
                decoded = decoder.decode(chunk)
                with output_lock:
                    total_read[name] += len(chunk)
                    remaining = max(0, MAX_OUTPUT_BYTES - len(output["stdout"]) - len(output["stderr"]))
                    if remaining:
                        output[name].extend(chunk[:remaining])
                if decoded and progress_callback:
                    progress_callback({"kind": "adapter_output", "stream": name, "text": decoded[:4096]})
        finally:
            pipe.close()

    process = None
    try:
        argv = [binary, *_build_argv(tool_id, spec, target, option_values, wordlist_path, run_dir)]
        input_text = target + "\n" if spec.get("target_position") == "stdin" else None
        creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if os.name == "nt" else 0
        env = os.environ.copy()
        env.update({"APPDATA": local_appdata, "LOCALAPPDATA": local_data, "HOME": run_dir})
        kwargs = {"stdin": subprocess.PIPE if input_text is not None else subprocess.DEVNULL, "stdout": subprocess.PIPE, "stderr": subprocess.PIPE, "shell": False, "bufsize": 0, "creationflags": creationflags, "cwd": run_dir, "env": env}
        if os.name != "nt":
            kwargs["start_new_session"] = True
        process = subprocess.Popen(argv, **kwargs)
        readers = [threading.Thread(target=on_stream, args=(name, getattr(process, name)), daemon=True) for name in ("stdout", "stderr")]
        for reader in readers:
            reader.start()
        if input_text is not None and process.stdin:
            try:
                process.stdin.write(input_text.encode("utf-8"))
                process.stdin.close()
            except BrokenPipeError:
                pass
        timeout = min(180, max(5, int(spec.get("timeout", 60))))
        try:
            exit_code = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            _stop_process_tree(process)
            process.wait(timeout=5)
            for reader in readers:
                reader.join(timeout=2)
            return {"status": "timeout", "engine": "external", "tool": tool_id, "binary": os.path.basename(binary), "argv": argv[1:], "timeout_seconds": timeout, "message": "Tool timed out; its process was stopped."}
        for reader in readers:
            reader.join(timeout=3)
        stdout = bytes(output["stdout"]).decode("utf-8", "replace")
        stderr = bytes(output["stderr"]).decode("utf-8", "replace")
        parsed = _parse_output(stdout, spec.get("parser", "text"))
        result = {
            "status": "complete" if exit_code == 0 else "tool_error",
            "engine": "external",
            "tool": tool_id,
            "binary": os.path.basename(binary),
            "argv": argv[1:],
            "exit_code": exit_code,
            "stdout": stdout,
            "stderr": stderr,
            "parsed": parsed,
            "output_truncated": total_read["stdout"] > len(output["stdout"]) or total_read["stderr"] > len(output["stderr"]),
            "bytes_received": total_read["stdout"] + total_read["stderr"],
            "wordlist_id": list_id,
            "wordlist_entries_supplied": wordlist_entries,
        }
        if progress_callback:
            progress_callback({"kind": "adapter_progress", "message": "Parsing tool output and saving the result"})
        return result
    except FileNotFoundError:
        return {"status": "unavailable", "engine": "not_installed", "tool": tool_id, "fallback": spec.get("fallback"), "message": "The executable was unavailable when the run started."}
    finally:
        if process and process.poll() is None:
            _stop_process_tree(process)
            process.wait(timeout=5)
        if created_temp:
            try:
                os.remove(created_temp)
            except OSError:
                pass
        shutil.rmtree(run_dir, ignore_errors=True)
