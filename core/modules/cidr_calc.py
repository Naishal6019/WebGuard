"""Pure-Python IP/CIDR subnet calculator (netmask-style)."""

import ipaddress


def analyze_cidr(cidr_input, max_sample_hosts=20):
    """Calculate network, netmask, broadcast, host counts, and scope flags for an IP or CIDR."""
    raw = (cidr_input or "").strip()
    if not raw:
        raise ValueError("Enter an IP address or CIDR block (e.g. 192.0.2.0/24).")
    try:
        network = ipaddress.ip_network(raw, strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid IP or CIDR notation: {exc}") from exc

    hosts = []
    if network.num_addresses <= 2:
        for ip in network:
            hosts.append(str(ip))
    else:
        for ip in network.hosts():
            hosts.append(str(ip))
            if len(hosts) >= max_sample_hosts:
                break

    usable_count = network.num_addresses if network.num_addresses <= 2 else max(0, network.num_addresses - 2)
    return {
        "input": raw,
        "network": str(network),
        "version": network.version,
        "network_address": str(network.network_address),
        "broadcast_address": str(network.broadcast_address),
        "netmask": str(network.netmask),
        "hostmask": str(network.hostmask),
        "prefix_length": network.prefixlen,
        "total_addresses": network.num_addresses,
        "usable_hosts": usable_count,
        "is_private": network.is_private,
        "is_global": network.is_global,
        "is_loopback": network.is_loopback,
        "sample_hosts": hosts,
    }
