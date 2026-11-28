"""Value types used by fields that Python has no built-in type for."""

from __future__ import annotations


class MacAddress(bytes):
    """A 6-byte hardware address that prints as ``aa:bb:cc:dd:ee:ff``."""

    def __new__(cls, raw: bytes) -> MacAddress:
        if len(raw) != 6:
            raise ValueError(f"a MAC address is 6 bytes, not {len(raw)}")
        return super().__new__(cls, raw)

    @classmethod
    def parse(cls, text: str) -> MacAddress:
        return cls(bytes.fromhex(text.replace(":", "").replace("-", "")))

    @property
    def is_broadcast(self) -> bool:
        return self == b"\xff" * 6

    @property
    def is_multicast(self) -> bool:
        return bool(self[0] & 0x01)

    def __str__(self) -> str:
        return bytes.hex(self, ":")

    def __repr__(self) -> str:
        return f"MacAddress('{self}')"
