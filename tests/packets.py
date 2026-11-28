"""Tiny builders for test packets (headers only as detailed as the tests need)."""

from __future__ import annotations

import struct
from ipaddress import ip_address

from sniffer.core import linktypes
from sniffer.core.frame import Frame

TS = 1_700_000_000_123_456_789  # 2023-11-14T22:13:20.123456789Z


def mac(text: str) -> bytes:
    return bytes.fromhex(text.replace(":", ""))


def ethernet(
    payload: bytes,
    ethertype: int,
    src: str = "02:00:00:00:00:01",
    dst: str = "02:00:00:00:00:02",
    vlan: int | None = None,
) -> bytes:
    header = mac(dst) + mac(src)
    if vlan is not None:
        header += struct.pack(">HH", 0x8100, vlan)
    return header + struct.pack(">H", ethertype) + payload


def ipv4(
    payload: bytes,
    protocol: int,
    src: str = "192.168.1.2",
    dst: str = "93.184.216.34",
    fragment: int = 0,
) -> bytes:
    return struct.pack(
        ">BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0x1234, fragment, 64, protocol, 0,
        ip_address(src).packed, ip_address(dst).packed,
    ) + payload


def ipv6(
    payload: bytes, next_header: int, src: str = "fe80::1", dst: str = "ff02::fb",
    extensions: bytes = b"",
) -> bytes:
    return struct.pack(
        ">IHBB16s16s", 6 << 28, len(extensions) + len(payload), next_header, 255,
        ip_address(src).packed, ip_address(dst).packed,
    ) + extensions + payload


def tcp(sport: int, dport: int, flags: int, payload: bytes = b"", options: bytes = b"", *,
        seq: int = 1, ack: int = 0, window: int = 64240) -> bytes:
    words = (20 + len(options)) // 4
    return struct.pack(
        ">HHIIHHHH", sport, dport, seq, ack, (words << 12) | flags, window, 0, 0
    ) + options + payload


def udp(sport: int, dport: int, payload: bytes = b"") -> bytes:
    return struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload


def icmp_echo(kind: int, ident: int, seq: int) -> bytes:
    return struct.pack(">BBHHH", kind, 0, 0, ident, seq) + b"abcd"


def arp(opcode: int, sender_mac: str, sender_ip: str, target_mac: str, target_ip: str) -> bytes:
    return (
        struct.pack(">HHBBH", 1, 0x0800, 6, 4, opcode)
        + mac(sender_mac) + ip_address(sender_ip).packed
        + mac(target_mac) + ip_address(target_ip).packed
    )


def null(payload: bytes, family: int = 2) -> bytes:
    return struct.pack("<I", family) + payload


# --- DNS -----------------------------------------------------------------------------


def dns_name(name: str) -> bytes:
    labels = [label.encode() for label in name.split(".") if label]
    return b"".join(bytes([len(label)]) + label for label in labels) + b"\x00"


def dns_question(name: str, qtype: int, qclass: int = 1) -> bytes:
    return dns_name(name) + struct.pack(">HH", qtype, qclass)


def dns_rr(name: bytes, rtype: int, rdata: bytes, ttl: int = 300, rclass: int = 1) -> bytes:
    """``name`` is raw wire format: dns_name(...) or a pointer like b"\\xc0\\x0c"."""
    return name + struct.pack(">HHIH", rtype, rclass, ttl, len(rdata)) + rdata


def dns_message(ident: int, flags: int, questions=(), answers=(), authority=(), additional=()):
    header = struct.pack(">HHHHHH", ident, flags, len(questions), len(answers), len(authority),
                         len(additional))
    return header + b"".join([*questions, *answers, *authority, *additional])


QNAME = b"\xc0\x0c"  # compression pointer to the first question's name


# --- DHCP ----------------------------------------------------------------------------


def dhcp_option(code: int, value: bytes) -> bytes:
    return bytes([code, len(value)]) + value


def dhcp(op: int, xid: int, client_mac: str, options: bytes, *, your_ip: str = "0.0.0.0",
         cookie: int = 0x63825363, flags: int = 0x8000) -> bytes:
    zero = bytes(4)
    header = struct.pack(">BBBBIHH", op, 1, 6, 0, xid, 0, flags)
    header += zero + ip_address(your_ip).packed + zero + zero
    header += mac(client_mac) + bytes(10) + bytes(64) + bytes(128)
    return header + struct.pack(">I", cookie) + options


def frame(
    data: bytes,
    link_type: int = linktypes.ETHERNET,
    number: int = 1,
    timestamp_ns: int = TS,
    original_length: int | None = None,
) -> Frame:
    return Frame(
        number=number,
        timestamp_ns=timestamp_ns,
        data=data,
        original_length=len(data) if original_length is None else original_length,
        link_type=link_type,
    )
