"""Build in-memory pcap_if/pcap_addr linked lists, so tests don't need Npcap."""

from __future__ import annotations

import ctypes
import socket
import sys
from ipaddress import ip_address

from sniffer.capture import npcap

# (address, netmask, broadcast); netmask/broadcast may be None.
AddrSpec = tuple[str, str | None, str | None]
# (name, description, flags, addresses)
DeviceSpec = tuple[str, str | None, int, list[AddrSpec]]


def sockaddr_buffer(value: str, family: int | None = None) -> ctypes.Array:
    """A raw sockaddr_in / sockaddr_in6 holding ``value`` (``fe80::1%12`` sets the scope)."""
    addr = ip_address(value)
    buf = ctypes.create_string_buffer(28)
    if family is None:
        family = socket.AF_INET if addr.version == 4 else socket.AF_INET6
    npcap.sockaddr.from_buffer(buf).sa_family = family
    if addr.version == 4:
        buf[4:8] = addr.packed
    else:
        buf[8:24] = addr.packed
        scope = int(addr.scope_id or 0)
        buf[24:28] = scope.to_bytes(4, sys.byteorder)
    return buf


def build_device_list(devices: list[DeviceSpec]):
    """Return (head pointer, keepalive list). Keep the list referenced while using the head."""
    keep: list[object] = []
    head = ctypes.POINTER(npcap.pcap_if)()
    for name, description, flags, addresses in reversed(devices):
        addr_head = ctypes.POINTER(npcap.pcap_addr)()
        for spec in reversed(addresses):
            node = npcap.pcap_addr()
            node.next = addr_head
            for field, value in zip(("addr", "netmask", "broadaddr"), spec, strict=True):
                if value is not None:
                    buf = sockaddr_buffer(value)
                    keep.append(buf)
                    setattr(node, field, ctypes.cast(buf, ctypes.POINTER(npcap.sockaddr)))
            keep.append(node)
            addr_head = ctypes.pointer(node)
        dev = npcap.pcap_if(
            next=head,
            name=name.encode(),
            description=description.encode() if description else None,
            addresses=addr_head,
            flags=flags,
        )
        keep.append(dev)
        head = ctypes.pointer(dev)
    return head, keep


def decode(raw: bytes | None) -> str:
    return raw.decode() if raw else ""
