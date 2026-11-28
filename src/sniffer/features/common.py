"""Small helpers the features share: addresses, domains, conversations."""

from __future__ import annotations

from ipaddress import IPv4Address, IPv6Address, ip_address

# second-level labels under a country code that act like a top level ("bbc.co.uk")
_SECOND_LEVEL = frozenset({"co", "com", "net", "org", "gov", "edu", "ac", "ne", "or", "go",
                           "gob", "mil", "nic", "ltd", "plc", "sch"})


def is_local(address) -> bool:
    """Private, link-local, loopback or multicast: not somewhere on the internet."""
    try:
        ip = address if isinstance(address, IPv4Address | IPv6Address) else ip_address(
            str(address))
    except ValueError:
        return False
    return not ip.is_global


def is_address(text: str) -> bool:
    try:
        ip_address(text.strip("[]"))
    except ValueError:
        return False
    return True


def base_domain(name: str) -> str:
    """The registrable part of a host name: "www.mail.google.com" -> "google.com",
    "news.bbc.co.uk" -> "bbc.co.uk" (a good guess without the public suffix list).
    An IP address stays as it is."""
    name = name.lower().rstrip(".")
    if is_address(name):
        return name
    labels = name.split(".")
    if len(labels) <= 2:
        return name
    if len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def is_domain(name: str) -> bool:
    """A real internet name (not "printer.local", an address, or a reverse lookup)."""
    name = name.lower().rstrip(".")
    if "." not in name or name.endswith((".local", ".arpa", ".lan", ".home", ".internal")):
        return False
    try:
        ip_address(name)
    except ValueError:
        return True
    return False


def addresses(d) -> tuple[object, object]:
    """(source, destination) IP of a packet, or (None, None)."""
    for version in ("ip", "ipv6"):
        nodes = d.field_index().get(f"{version}.src")
        if nodes:
            return nodes[0].value, d.value(f"{version}.dst")
    return None, None


def conversation(d) -> tuple[str, int] | None:
    """("tcp", stream) or ("udp", stream) of a packet, or None."""
    for transport in ("tcp", "udp"):
        stream = d.value(f"{transport}.stream")
        if stream is not None:
            return transport, stream
    return None


def ports(d) -> tuple[int | None, int | None]:
    for transport in ("tcp", "udp"):
        source = d.value(f"{transport}.srcport")
        if source is not None:
            return source, d.value(f"{transport}.dstport")
    return None, None
