"""Bytes no dissector claimed."""

from __future__ import annotations

from sniffer.core.fields import FieldType, field, protocol
from sniffer.core.registry import REGISTRY

PROTO = protocol("data", "Data", "Data")
DATA = field("data.data", "Data", FieldType.BYTES)
LENGTH = field("data.len", "Length")


@REGISTRY.dissector(PROTO)
def dissect_data(buf, pkt, tree):
    length = buf.captured_length
    if length == 0:
        return 0
    node = tree.add_protocol(PROTO, buf, 0, length, label=f"Data ({length} bytes)")
    node.add(DATA, 0, length)
    node.add_generated(LENGTH, length)
    return length
