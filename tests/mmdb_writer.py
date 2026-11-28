"""Write tiny MaxMind DB files for tests (enough of the format 2.0 spec: maps, strings,
unsigned integers, arrays, booleans; record sizes 24, 28 and 32)."""

from __future__ import annotations

import struct
from ipaddress import ip_network

from sniffer.geo import METADATA_MARKER


def _control(kind: int, size: int) -> bytes:
    extended = kind > 7
    first = (0 if extended else kind) << 5
    if size < 29:
        head, tail = bytes([first | size]), b""
    elif size < 285:
        head, tail = bytes([first | 29]), bytes([size - 29])
    elif size < 65821:
        head, tail = bytes([first | 30]), (size - 285).to_bytes(2)
    else:
        head, tail = bytes([first | 31]), (size - 65821).to_bytes(3)
    return head + (bytes([kind - 7]) if extended else b"") + tail


def encode(value) -> bytes:
    if isinstance(value, dict):
        return _control(7, len(value)) + b"".join(encode(k) + encode(v) for k, v in value.items())
    if isinstance(value, list):
        return _control(11, len(value)) + b"".join(encode(v) for v in value)
    if isinstance(value, str):
        raw = value.encode()
        return _control(2, len(raw)) + raw
    if isinstance(value, bool):
        return _control(14, int(value))
    if isinstance(value, int):
        raw = value.to_bytes((value.bit_length() + 7) // 8) if value else b""
        kind = 5 if len(raw) <= 2 else 6 if len(raw) <= 4 else 9
        return _control(kind, len(raw)) + raw
    if isinstance(value, float):
        return _control(3, 8) + struct.pack(">d", value)
    raise TypeError(type(value))


def build(networks, *, record_size=24, ip_version=6, database_type="Test-Country") -> bytes:
    """``networks``: [(cidr, record dict)]. Returns the file's bytes."""
    nodes = [[None, None]]
    data = bytearray()
    bits_total = 128 if ip_version == 6 else 32
    for cidr, record in networks:
        network = ip_network(cidr)
        value, prefix = int(network.network_address), network.prefixlen
        if network.version == 4 and ip_version == 6:
            prefix += 96  # IPv4 sits under ::/96
        offset = len(data)
        data += encode(record)
        node = 0
        for i in range(prefix):
            bit = (value >> (bits_total - 1 - i)) & 1
            if i == prefix - 1:
                nodes[node][bit] = ("data", offset)
            else:
                child = nodes[node][bit]
                if child is None or child[0] != "node":
                    nodes.append([None, None])
                    nodes[node][bit] = ("node", len(nodes) - 1)
                node = nodes[node][bit][1]
    count = len(nodes)

    def number(entry) -> int:
        if entry is None:
            return count
        return entry[1] if entry[0] == "node" else count + 16 + entry[1]

    tree = bytearray()
    for left, right in nodes:
        a, b = number(left), number(right)
        if record_size == 24:
            tree += a.to_bytes(3) + b.to_bytes(3)
        elif record_size == 28:
            tree += (a & 0xFFFFFF).to_bytes(3) + bytes([(a >> 24) << 4 | (b >> 24)])
            tree += (b & 0xFFFFFF).to_bytes(3)
        else:
            tree += a.to_bytes(4) + b.to_bytes(4)
    metadata = encode({"node_count": count, "record_size": record_size,
                       "ip_version": ip_version, "database_type": database_type,
                       "languages": ["en"], "binary_format_major_version": 2,
                       "binary_format_minor_version": 0, "build_epoch": 1_700_000_000,
                       "description": {"en": "sniffer test database"}})
    return bytes(tree) + bytes(16) + bytes(data) + METADATA_MARKER + metadata


def country(iso: str, name: str) -> dict:
    return {"country": {"iso_code": iso, "names": {"en": name}}}


def asn(number: int, org: str) -> dict:
    return {"autonomous_system_number": number, "autonomous_system_organization": org}
