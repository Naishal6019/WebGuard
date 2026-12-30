# WebGuard Comprehensive Port & Exposed Infrastructure Service Prober
import socket
import concurrent.futures
from core.rules_loader import load_rule_pack

_port_pack = load_rule_pack("port_profiles.json", default={})
COMMON_PORTS = list(_port_pack.get("common") or [
    {"port": 80, "service": "HTTP", "type": "web"},
    {"port": 443, "service": "HTTPS", "type": "web"},
    {"port": 8080, "service": "HTTP-Proxy / Alt Web", "type": "web"},
    {"port": 8443, "service": "HTTPS-Alt", "type": "web"},
    {"port": 22, "service": "SSH Remote Access", "type": "infra"},
])
EXTENDED_PORTS = list(_port_pack.get("extended") or [])

def probe_single_port(hostname, port_info, timeout=1.2):
    port = port_info["port"]
    banner = None
    is_open = False

    try:
        sock = socket.create_connection((hostname, port), timeout=timeout)
        if sock:
            is_open = True
            # Attempt gentle banner grab
            try:
                if port in (80, 8080, 8000, 3000, 5000, 8888, 9000):
                    sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
                elif port == 21:
                    pass
                data = sock.recv(256)
                if data:
                    banner = data.decode("utf-8", errors="ignore").splitlines()[0][:60]
            except Exception:
                pass
        if "sock" in locals():
            sock.close()
    except Exception:
        pass

    if is_open:
        return {
            "port": port,
            "service": port_info["service"],
            "type": port_info["type"],
            "banner": banner or "Open"
        }
    return None

def parse_port_range(port_range_str):
    """Parse a custom port spec like '80,443,8000-8100' into a sorted list of unique ports (1-65535)."""
    if not isinstance(port_range_str, str) or not port_range_str.strip():
        return []
    ports = set()
    for part in port_range_str.split(","):
        token = part.strip()
        if not token:
            continue
        if "-" in token:
            pieces = token.split("-", 1)
            try:
                start = int(pieces[0].strip())
                end = int(pieces[1].strip())
            except ValueError as exc:
                raise ValueError(f"Invalid port range token: '{token}'") from exc
            if not (1 <= start <= 65535 and 1 <= end <= 65535 and start <= end):
                raise ValueError(f"Port range '{token}' must be between 1 and 65535 with start <= end.")
            ports.update(range(start, end + 1))
        else:
            try:
                port_num = int(token)
            except ValueError as exc:
                raise ValueError(f"Invalid port number: '{token}'") from exc
            if not 1 <= port_num <= 65535:
                raise ValueError(f"Port {port_num} must be between 1 and 65535.")
            ports.add(port_num)
    return sorted(ports)


def _port_list_for_profile(profile="standard", port_range=None):
    known = {p["port"]: p for p in COMMON_PORTS + EXTENDED_PORTS}
    if port_range:
        return [known.get(num, {"port": num, "service": f"TCP/{num}", "type": "unknown"}) for num in parse_port_range(port_range)]
    if profile == "quick":
        return list(COMMON_PORTS)
    if profile == "top1024":
        return [known.get(num, {"port": num, "service": f"TCP/{num}", "type": "unknown"}) for num in range(1, 1025)]
    if profile == "full":
        return [known.get(num, {"port": num, "service": f"TCP/{num}", "type": "unknown"}) for num in range(1, 65536)]
    return list(COMMON_PORTS + EXTENDED_PORTS)


def scan_target_ports(hostname, max_workers=20, timeout=1.2, profile="standard", port_range=None):
    """
    Scans TCP ports against the target host.
    Profiles: 'quick' (33 common), 'standard'/'deep' (78 curated),
    'top1024' (1-1024), 'full' (1-65535), or a custom `port_range` string.
    Returns: (findings_list, open_ports_list)
    """
    findings = []
    open_ports = []
    port_list = _port_list_for_profile(profile=profile, port_range=port_range)
    effective_workers = max(1, min(int(max_workers), 200))
    effective_timeout = timeout
    if len(port_list) > 500:
        effective_workers = max(effective_workers, 120)
        effective_timeout = min(timeout, 0.35)

    with concurrent.futures.ThreadPoolExecutor(max_workers=effective_workers) as executor:
        futures = [executor.submit(probe_single_port, hostname, p, effective_timeout) for p in port_list]
        for f in concurrent.futures.as_completed(futures):
            res = f.result()
            if res:
                open_ports.append(res)

    open_ports.sort(key=lambda x: x["port"])

    # Analyze open ports for high-impact security findings
    for p in open_ports:
        port_num = p["port"]
        ptype = p["type"]
        service_name = p["service"]

        if ptype == "database":
            findings.append({
                "id": f"SEC-PORT-EXPOSED-DB-{port_num}",
                "title": f"Open port commonly associated with {service_name}: {port_num}",
                "severity": "Medium",
                "category": "Broken Access Control",
                "owasp": "A01:2021-Broken Access Control",
                "cwe": "CWE-284",
                "details": f"TCP port {port_num} accepted a connection. The service identity and access controls have not been verified; {service_name} is inferred from the port number.",
                "evidence": f"Port {port_num} responded open with banner: {p['banner']}",
                "recommendation": f"Configure firewall rules to restrict port {port_num} strictly to private VPC subnets."
            })
        elif port_num in (2375, 6443):
            findings.append({
                "id": f"SEC-PORT-CONTAINER-{port_num}",
                "title": f"Container / Orchestration API exposed: Port {port_num} ({service_name})",
                "severity": "Critical",
                "category": "Security Misconfiguration",
                "owasp": "A05:2021-Security Misconfiguration",
                "cwe": "CWE-284",
                "details": f"Port {port_num} ({service_name}) is reachable externally. Exposing Docker daemon or Kubernetes APIs can lead to complete cluster or host takeover.",
                "evidence": f"Port {port_num} open",
                "recommendation": "Bind container management APIs to private loops and enforce mTLS authentication."
            })
        elif port_num in (23, 21):
            findings.append({
                "id": f"SEC-PORT-CLEARTEXT-{port_num}",
                "title": f"Legacy unencrypted remote protocol exposed: Port {port_num} ({service_name})",
                "severity": "High" if port_num == 23 else "Medium",
                "category": "Cryptographic Failures",
                "owasp": "A02:2021-Cryptographic Failures",
                "cwe": "CWE-319",
                "details": f"Port {port_num} ({service_name}) transmits credentials and traffic in unencrypted cleartext across the network.",
                "evidence": f"Port {port_num} open",
                "recommendation": "Disable Telnet/FTP and enforce SSH or SFTP exclusively."
            })
        elif port_num in (3389, 5900):
            findings.append({
                "id": f"SEC-PORT-RDP-{port_num}",
                "title": f"Remote graphical desktop service exposed: Port {port_num} ({service_name})",
                "severity": "Medium",
                "category": "Security Misconfiguration",
                "owasp": "A05:2021-Security Misconfiguration",
                "cwe": "CWE-16",
                "details": f"Port {port_num} ({service_name}) is directly accessible to the internet, inviting brute-force and credential stuffing attacks.",
                "evidence": f"Port {port_num} open",
                "recommendation": "Place RDP/VNC endpoints behind an enterprise VPN or bastion gateway with MFA."
            })
        elif port_num in (3000, 5000, 8000, 8888, 9000, 8081):
            findings.append({
                "id": f"SEC-PORT-DEV-{port_num}",
                "title": f"Development / Management service port exposed: Port {port_num} ({service_name})",
                "severity": "Medium",
                "category": "Security Misconfiguration",
                "owasp": "A05:2021-Security Misconfiguration",
                "cwe": "CWE-16",
                "details": f"Port {port_num} ({service_name}) appears open. This often hosts staging instances, metrics dashboards, or administrative consoles.",
                "evidence": f"Port {port_num} open",
                "recommendation": "Review whether this port is required on public interfaces and bind to localhost/internal VPN if unnecessary."
            })

    return findings, open_ports
