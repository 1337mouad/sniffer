"""Bounds-checked views of packet bytes (what Wireshark calls a tvbuff).

A dissector gets a :class:`Buffer` whose offset 0 is the first byte of its protocol.
Every read is checked against two limits:

* the **reported** length: how long the protocol headers say this data is. Reading
  past it means the packet is malformed.
* the **captured** length: how many of those bytes were actually captured (a
  snaplen can cut packets short). Reading past it means "packet size limited
  during capture", which is not the packet's fault.
"""

from __future__ import annotations

import struct
from ipaddress import IPv4Address, IPv6Address

from sniffer.core.values import MacAddress

# Precompiled readers: unpacking in place is faster than slicing then converting.
_UNPACK = {
    (1, False): struct.Struct("B").unpack_from, (1, True): struct.Struct("B").unpack_from,
    (2, False): struct.Struct(">H").unpack_from, (2, True): struct.Struct("<H").unpack_from,
    (4, False): struct.Struct(">I").unpack_from, (4, True): struct.Struct("<I").unpack_from,
    (8, False): struct.Struct(">Q").unpack_from, (8, True): struct.Struct("<Q").unpack_from,
}
_U8, _U16, _U32 = _UNPACK[(1, False)], _UNPACK[(2, False)], _UNPACK[(4, False)]
# The same addresses come up packet after packet: keep their (immutable) objects.
_ADDRESSES: dict[bytes, object] = {}
_MAX_ADDRESSES = 65536


def _address(raw: bytes, kind):
    found = _ADDRESSES.get(raw)
    if found is None:
        if len(_ADDRESSES) >= _MAX_ADDRESSES:
            _ADDRESSES.clear()
        found = _ADDRESSES[raw] = kind(raw)
    return found


class DissectionError(Exception):
    """The packet doesn't follow its protocol's rules (malformed)."""


class OutOfBounds(DissectionError):
    def __init__(self, offset: int, length: int, available: int, *, captured: bool):
        self.offset = offset
        self.length = length
        self.available = available
        self.captured = captured  # True: ran past the captured bytes, not past the packet
        where = "captured data" if captured else "packet"
        super().__init__(
            f"reading {length} bytes at offset {offset} runs past the end of the {where} "
            f"({available} bytes)"
        )


class Buffer:
    __slots__ = ("data", "start", "reported_length", "captured_length", "name")

    def __init__(
        self,
        data: bytes,
        start: int = 0,
        reported_length: int | None = None,
        *,
        name: str = "Frame",
    ):
        available = max(len(data) - start, 0)
        self.data = data
        self.start = start  # position of offset 0 inside ``data`` (for the hex view)
        self.reported_length = available if reported_length is None else max(reported_length, 0)
        self.captured_length = min(self.reported_length, available)
        self.name = name  # which bytes these are: "Frame", later "Reassembled TCP", ...

    def subset(self, offset: int, length: int | None = None) -> Buffer:
        """A view starting at ``offset``. ``length`` is clamped to what this view holds."""
        if offset < 0 or offset > self.reported_length:
            raise OutOfBounds(offset, 0, self.reported_length, captured=False)
        remaining = self.reported_length - offset
        length = remaining if length is None else max(0, min(length, remaining))
        return Buffer(self.data, self.start + offset, length, name=self.name)

    def remaining(self, offset: int) -> int:
        return max(self.reported_length - offset, 0)

    def absolute(self, offset: int) -> int:
        return self.start + offset

    # --- reads ----------------------------------------------------------------

    def _check(self, offset: int, length: int) -> None:
        if offset < 0 or length < 0 or offset + length > self.reported_length:
            raise OutOfBounds(offset, length, self.reported_length, captured=False)
        if offset + length > self.captured_length:
            raise OutOfBounds(offset, length, self.captured_length, captured=True)

    def get_bytes(self, offset: int, length: int) -> bytes:
        self._check(offset, length)
        begin = self.start + offset
        return self.data[begin : begin + length]

    def uint(self, offset: int, length: int, *, little_endian: bool = False) -> int:
        unpack = _UNPACK.get((length, little_endian))
        if unpack is not None:
            self._check(offset, length)
            return unpack(self.data, self.start + offset)[0]
        return int.from_bytes(self.get_bytes(offset, length), "little" if little_endian else "big")

    def u8(self, offset: int) -> int:
        self._check(offset, 1)
        return self.data[self.start + offset]

    def u16(self, offset: int) -> int:
        self._check(offset, 2)
        return _U16(self.data, self.start + offset)[0]

    def u24(self, offset: int) -> int:
        return self.uint(offset, 3)

    def u32(self, offset: int) -> int:
        self._check(offset, 4)
        return _U32(self.data, self.start + offset)[0]

    def u64(self, offset: int) -> int:
        return self.uint(offset, 8)

    def u16le(self, offset: int) -> int:
        return self.uint(offset, 2, little_endian=True)

    def u32le(self, offset: int) -> int:
        return self.uint(offset, 4, little_endian=True)

    def ipv4(self, offset: int) -> IPv4Address:
        return _address(self.get_bytes(offset, 4), IPv4Address)

    def ipv6(self, offset: int) -> IPv6Address:
        return _address(self.get_bytes(offset, 16), IPv6Address)

    def mac(self, offset: int) -> MacAddress:
        return _address(self.get_bytes(offset, 6), MacAddress)

    def __repr__(self) -> str:
        return (
            f"Buffer(start={self.start}, reported={self.reported_length}, "
            f"captured={self.captured_length})"
        )
