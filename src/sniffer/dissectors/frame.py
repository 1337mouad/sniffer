"""The "Frame" layer: capture metadata, then hand off by link type."""

from __future__ import annotations

from sniffer.core import linktypes
from sniffer.core.fields import FieldType, field, protocol
from sniffer.core.registry import REGISTRY

PROTO = protocol("frame", "Frame", "Frame")
TIME = field("frame.time", "Arrival Time", FieldType.ABSOLUTE_TIME)
TIME_EPOCH = field("frame.time_epoch", "Epoch Arrival Time", FieldType.RELATIVE_TIME)
TIME_DELTA = field(
    "frame.time_delta", "Time delta from previous captured frame", FieldType.RELATIVE_TIME
)
TIME_RELATIVE = field(
    "frame.time_relative", "Time since reference or first frame", FieldType.RELATIVE_TIME
)
NUMBER = field("frame.number", "Frame Number")
LENGTH = field("frame.len", "Frame Length", unit=" bytes")
CAPTURED_LENGTH = field("frame.cap_len", "Capture Length", unit=" bytes")
LINK_TYPE = field("frame.link_type", "Link type", strings=linktypes.NAMES)
PROTOCOLS = field("frame.protocols", "Protocols in frame", FieldType.STRING)
INTERFACE_ID = field("frame.interface_id", "Interface id")
COMMENTS = protocol("pkt_comment", "Packet comments", "Comment")
COMMENT = field("frame.comment", "Comment", FieldType.STRING)
MARKED = field("frame.marked", "Frame is marked", FieldType.BOOL)


@REGISTRY.dissector(PROTO)
def dissect_frame(buf, pkt, tree):
    f = pkt.frame
    wire, captured = f.original_length, f.captured_length
    if f.comments:  # pcapng packet comments come first, like in Wireshark
        comments = tree.add_protocol(COMMENTS, buf, 0, 0, label="Packet comments")
        for text in f.comments:
            comments.add(COMMENT, 0, 0, value=text, label=text)
    node = tree.add_protocol(
        PROTO, buf, 0, captured,
        label=f"Frame {f.number}: {wire} bytes on wire ({wire * 8} bits), "
        f"{captured} bytes captured ({captured * 8} bits)",
    )
    node.add(INTERFACE_ID, 0, 0, value=f.interface_id)
    node.add(TIME, 0, 0, value=f.timestamp_ns)
    node.add(TIME_EPOCH, 0, 0, value=f.timestamp_ns)
    if pkt.delta_ns is not None:
        node.add_generated(TIME_DELTA, pkt.delta_ns)
    if pkt.relative_ns is not None:
        node.add_generated(TIME_RELATIVE, pkt.relative_ns)
    node.add(NUMBER, 0, 0, value=f.number)
    node.add(LENGTH, 0, 0, value=wire)
    node.add(CAPTURED_LENGTH, 0, 0, value=captured)
    node.add(LINK_TYPE, 0, 0, value=f.link_type)
    node.add_generated(MARKED, f.marked)
    pkt.data["frame.protocols"] = node.add_generated(PROTOCOLS, "")

    if pkt.lookup("link_type", f.link_type) is None:
        pkt.columns.set(protocol=linktypes.name(f.link_type))
    pkt.call("link_type", f.link_type, buf, tree)
