import ipaddress
import socket
import os
import re
from urllib.parse import urlparse, urlunparse

def is_local_testing_allowed():
    """Returns True if local/private targets are explicitly allowed via environment variable."""
    return os.environ.get("WEBLOCAL_ALLOW", "false").lower() in ("true", "1", "yes")


def normalize_allowed_hosts(values):
    """Validate explicit exact-host scope additions; wildcard scope is not accepted."""
    if values is None:
        return []
    if isinstance(values, str):
        values = values.split(",")
    if not isinstance(values, (list, tuple, set)):
        raise ValueError("Allowed hosts must be a list of exact hostnames.")
    cleaned = []
    for raw in values:
        if not isinstance(raw, str):
            raise ValueError("Allowed hosts must be exact hostnames without URLs or paths.")
        host = raw.strip().lower().rstrip(".")
        if not host:
            continue
        if "://" in host or "/" in host or "*" in host or "@" in host:
            raise ValueError("Enter exact hostnames only; URLs, paths, credentials, and wildcards are not allowed.")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if len(host) > 253 or not all(
                re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                for label in host.split(".")
            ):
                raise ValueError(f"Invalid allowed hostname: {host}")
        if host not in cleaned:
            cleaned.append(host)
    return cleaned

def is_disallowed_ip(ip_obj):
    """
    Evaluates whether an IP address belongs to a private, loopback, multicast, or metadata range.
    Accurately handles NAT64 (RFC 6052 64:ff9b::/96) and IPv4-mapped addresses.
    """
    if ip_obj.is_loopback:
        return True, "loopback address"

    if ip_obj.is_link_local:
        return True, "link-local address"

    if ip_obj.is_multicast:
        return True, "multicast address"

    if ip_obj.is_unspecified:
        return True, "unspecified address"

    if str(ip_obj) == "169.254.169.254":
        return True, "cloud metadata service (169.254.169.254)"

    if ip_obj.is_private:
        return True, "private network address"

    # Handle IPv6-embedded IPv4 addresses (NAT64 and IPv4-mapped)
    if isinstance(ip_obj, ipaddress.IPv6Address):
        # NAT64 Well-Known Prefix (64:ff9b::/96) used by ISPs & mobile networks
        nat64_net = ipaddress.IPv6Network("64:ff9b::/96")
        if ip_obj in nat64_net:
            try:
                embedded_v4 = ipaddress.IPv4Address(ip_obj.packed[-4:])
                if (
                    embedded_v4.is_private or
                    embedded_v4.is_loopback or
                    embedded_v4.is_link_local or
                    embedded_v4.is_unspecified or
                    str(embedded_v4) == "169.254.169.254"
                ):
                    return True, f"private address via NAT64 ({embedded_v4})"
                # Legitimate public target routed over NAT64
                return False, ""
            except Exception:
                pass

        # Standard IPv4-mapped IPv6 (::ffff:192.0.2.1)
        if ip_obj.ipv4_mapped:
            mapped_v4 = ip_obj.ipv4_mapped
            if (
                mapped_v4.is_private or
                mapped_v4.is_loopback or
                mapped_v4.is_link_local or
                mapped_v4.is_unspecified or
                str(mapped_v4) == "169.254.169.254"
            ):
                return True, f"private address via IPv4 mapping ({mapped_v4})"
            return False, ""

    # Reserved addresses check (e.g. 240.0.0.0/4), excluding NAT64 which was handled above
    if ip_obj.is_reserved:
        return True, "reserved address"

    return False, ""

def validate_target(raw_url, allow_local=None):
    """
    Validates and normalizes target URL, guarding against SSRF and private network attacks.
    Returns: (normalized_url, parsed_url, resolved_ip)
    """
    if not raw_url or not isinstance(raw_url, str):
        raise ValueError("Please provide a valid website URL.")

    url_str = raw_url.strip()
    if not url_str.startswith(("http://", "https://")):
        url_str = "https://" + url_str

    parsed = urlparse(url_str)

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Invalid protocol scheme. Only HTTP and HTTPS are supported.")

    hostname = parsed.hostname
    if not hostname:
        raise ValueError("Invalid target: Hostname could not be parsed.")

    # Prohibit embedded credentials (e.g. http://user:pass@example.com)
    if parsed.username or parsed.password:
        raise ValueError("URLs containing embedded credentials are not allowed.")

    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    # Resolve hostname to IP to prevent SSRF against internal/cloud infrastructure
    try:
        addr_info = socket.getaddrinfo(hostname, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except socket.gaierror:
        raise ValueError(f"Domain '{hostname}' could not be resolved. Please check spelling and connectivity.")

    if not addr_info:
        raise ValueError(f"No IP addresses resolved for domain '{hostname}'.")

    # Prefer IPv4 or the first valid resolved IP for display
    resolved_ip = addr_info[0][4][0]
    for item in addr_info:
        # If an IPv4 address is available, prefer displaying IPv4
        candidate_ip = item[4][0]
        if ":" not in candidate_ip:
            resolved_ip = candidate_ip
            break

    # Check local permission
    permit_local = allow_local if allow_local is not None else is_local_testing_allowed()

    for item in addr_info:
        ip_str = item[4][0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            continue

        if not permit_local:
            disallowed, reason = is_disallowed_ip(ip_obj)
            if disallowed:
                raise ValueError(
                    f"SSRF Protection: Access to {reason} ({ip_str}) is blocked. "
                    "To test local targets like Juice Shop or DVWA, enable the 'Allow Local Targets' checkbox or set WEBLOCAL_ALLOW=true."
                )

    # Normalize path if empty
    path = parsed.path if parsed.path else "/"
    normalized = urlunparse((
        parsed.scheme,
        parsed.netloc,
        path,
        parsed.params,
        parsed.query,
        ""  # strip fragments
    ))

    return normalized, parsed, resolved_ip
