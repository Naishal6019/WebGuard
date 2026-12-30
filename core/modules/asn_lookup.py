# WebGuard Autonomous System Number (ASN) & Network CIDR Resolver
# Maps target IP to ASN ownership, routing prefixes, and organizational sibling subnets

import requests
import ipaddress

def lookup_asn_and_network(ip_str, timeout=3):
    """
    Resolves ASN, BGP routing prefix, and ISP / Organization ownership for the given target IP.
    Returns: asn_data dict
    """
    asn_data = {
        "ip": ip_str,
        "asn": "Unknown",
        "org": "Unknown Organization",
        "network_cidr": "Unknown",
        "country": "Unknown",
        "city": "Unknown"
    }

    # Skip private / loopback IPs
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_private or ip_obj.is_loopback:
            asn_data["org"] = "Internal / Private Network"
            asn_data["asn"] = "RFC1918"
            return asn_data
    except Exception:
        return asn_data

    # Query public RDAP / IP info API
    try:
        resp = requests.get(
            f"https://ipapi.co/{ip_str}/json/",
            timeout=timeout,
            headers={"User-Agent": "WebGuard-ASN-Resolver/2.0"}
        )
        if resp.status_code == 200:
            data = resp.json()
            if not data.get("error"):
                asn_data["asn"] = data.get("asn", "Unknown")
                asn_data["org"] = data.get("org", data.get("asn_org", "Unknown Organization"))
                asn_data["network_cidr"] = data.get("network", "Unknown")
                asn_data["country"] = data.get("country_name", data.get("country", "Unknown"))
                asn_data["city"] = data.get("city", "Unknown")
                return asn_data
    except Exception:
        pass

    # Fallback secondary lookup
    try:
        resp = requests.get(
            f"http://ip-api.com/json/{ip_str}?fields=status,message,country,city,as,org,query",
            timeout=timeout,
            headers={"User-Agent": "WebGuard-ASN-Resolver/2.0"}
        )
        if resp.status_code == 200:
            data = resp.json()
            if data.get("status") == "success":
                asn_data["asn"] = data.get("as", "").split(" ")[0] if data.get("as") else "Unknown"
                asn_data["org"] = data.get("org", data.get("as", "Unknown Organization"))
                asn_data["country"] = data.get("country", "Unknown")
                asn_data["city"] = data.get("city", "Unknown")
    except Exception:
        pass

    return asn_data

