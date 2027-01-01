"""Example ingest mapping for the rule. Load IANA's IPv4 and IPv6 CSVs once."""
import csv
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network


WELL_KNOWN_NAT64 = ip_network("64:ff9b::/96")
GLOBAL_UNICAST_V6 = ip_network("2000::/3")


def load_special_ranges(paths):
    ranges = []
    for path in paths:
        with open(path, newline="", encoding="utf-8-sig") as stream:
            for row in csv.DictReader(stream):
                public = all(row[key].split()[:1] == ["True"] for key in ("Source", "Globally Reachable"))
                for block in row["Address Block"].split(","):
                    ranges.append((ip_network(block.split()[0]), public))
    return sorted(ranges, key=lambda entry: entry[0].prefixlen, reverse=True)


def source_fields(value, ranges):
    if not isinstance(value, str) or "%" in value:
        return None, None
    try:
        address = ip_address(value)
    except ValueError:
        return None, None
    if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    scope_address = address
    if address in WELL_KNOWN_NAT64:
        scope_address = IPv4Address(address.packed[-4:])
    public = scope_address.version == 4 or scope_address in GLOBAL_UNICAST_V6
    for network, allowed in ranges:
        if scope_address in network:
            public = allowed
            break
    return str(address), "public" if public and not scope_address.is_multicast else "nonpublic"


def firewall_verdict(action, blocked):
    """Reconcile raw fields before Boolean indexing. Code 2 assumes vendor-confirmed permit semantics."""
    if isinstance(action, str):
        action = action.lower()
    flag = None if blocked is None else str(blocked).lower()
    if flag in ("true", "1") or action == "deny":
        return "deny"
    if flag not in (None, "false", "0"):
        return "unknown"
    if action in ("allow", "accept", "forward", 2):
        return "allow"
    if action is None and flag in ("false", "0"):
        return "allow"
    return "unknown"


def destination_port(value):
    """Return one losslessly parsed TCP/UDP port, or None to omit dst_port."""
    if isinstance(value, str):
        if not value.isascii() or not value.isdecimal():
            return None
        digits = value.lstrip("0") or "0"
        if len(digits) > 5:
            return None
        value = int(digits)
    elif isinstance(value, float) and value.is_integer():
        value = int(value)
    if type(value) is int and 0 <= value <= 65535:
        return value
    return None
