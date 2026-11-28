"""TCP (RFC 9293): header, flags, options, conversation analysis and reassembly.

The analysis (relative sequence numbers, stream indexes, retransmissions...) is in
tcp_analysis.py; putting messages split over several segments back together is in
tcp_reassembly.py.
"""

from __future__ import annotations

from sniffer.core.fields import Base, FieldType, field, protocol
from sniffer.core.registry import REGISTRY
from sniffer.core.tree import Severity
from sniffer.dissectors.tcp_analysis import FLAGS as ANALYSIS_INFO
from sniffer.dissectors.tcp_analysis import (
    NO_SCALING,
    SCALE_UNKNOWN,
    FrameAnalysis,
    TcpAnalyzer,
)
from sniffer.dissectors.tcp_reassembly import MAX_PDU, Part, TcpReassembler, rebuild

R = REGISTRY
R.table("tcp.port", "TCP port")

OPTION_NAMES = {
    0: "End of Option List (EOL)", 1: "No-Operation (NOP)", 2: "Maximum segment size",
    3: "Window scale", 4: "SACK permitted", 5: "SACK", 8: "Timestamps", 28: "User Timeout",
    29: "TCP Authentication Option", 30: "Multipath TCP", 34: "TCP Fast Open Cookie",
}
# (bit, column name, flag letter for "[TCP Flags: ...]") from high bit to low
FLAG_BITS = [
    (0x800, None, "R"), (0x400, None, "R"), (0x200, None, "R"), (0x100, "AE", "A"),
    (0x080, "CWR", "C"), (0x040, "ECE", "E"), (0x020, "URG", "U"), (0x010, "ACK", "A"),
    (0x008, "PSH", "P"), (0x004, "RST", "R"), (0x002, "SYN", "S"), (0x001, "FIN", "F"),
]
COLUMN_ORDER = ["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR", "AE"]  # Wireshark's

PROTO = protocol("tcp", "Transmission Control Protocol", "TCP")
SRCPORT = field("tcp.srcport", "Source Port")
DSTPORT = field("tcp.dstport", "Destination Port")
PORT = field("tcp.port", "Source or Destination Port")
SEQ_RAW = field("tcp.seq_raw", "Sequence Number (raw)")
ACK_RAW = field("tcp.ack_raw", "Acknowledgment number (raw)")
HDR_LEN = field("tcp.hdr_len", "Header Length", bitmask=0xF0, unit=" bytes")
FLAGS = field("tcp.flags", "Flags", base=Base.HEX)
FLAG_RES = field("tcp.flags.res", "Reserved", FieldType.BOOL, bitmask=0x0E00)
FLAG_AE = field("tcp.flags.ae", "Accurate ECN", FieldType.BOOL, bitmask=0x0100)
FLAG_CWR = field("tcp.flags.cwr", "Congestion Window Reduced", FieldType.BOOL, bitmask=0x0080)
FLAG_ECE = field("tcp.flags.ece", "ECN-Echo", FieldType.BOOL, bitmask=0x0040)
FLAG_URG = field("tcp.flags.urg", "Urgent", FieldType.BOOL, bitmask=0x0020)
FLAG_ACK = field("tcp.flags.ack", "Acknowledgment", FieldType.BOOL, bitmask=0x0010)
FLAG_PSH = field("tcp.flags.push", "Push", FieldType.BOOL, bitmask=0x0008)
FLAG_RST = field("tcp.flags.reset", "Reset", FieldType.BOOL, bitmask=0x0004)
FLAG_SYN = field("tcp.flags.syn", "Syn", FieldType.BOOL, bitmask=0x0002)
FLAG_FIN = field("tcp.flags.fin", "Fin", FieldType.BOOL, bitmask=0x0001)
FLAGS_STR = field("tcp.flags.str", "TCP Flags", FieldType.STRING)
WINDOW = field("tcp.window_size_value", "Window")
CHECKSUM = field("tcp.checksum", "Checksum", base=Base.HEX)
URGENT = field("tcp.urgent_pointer", "Urgent Pointer")
OPTIONS = field("tcp.options", "Options", FieldType.BYTES)
OPTION_KIND = field("tcp.option_kind", "Kind", strings=OPTION_NAMES)
OPTION_LEN = field("tcp.option_len", "Length")
MSS = field("tcp.options.mss_val", "MSS Value")
WSCALE_SHIFT = field("tcp.options.wscale.shift", "Shift count")
WSCALE_MULTIPLIER = field("tcp.options.wscale.multiplier", "Multiplier")
SACK_LE = field("tcp.options.sack_le", "left edge")
SACK_RE = field("tcp.options.sack_re", "right edge")
TSVAL = field("tcp.options.timestamp.tsval", "Timestamp value")
TSECR = field("tcp.options.timestamp.tsecr", "Timestamp echo reply")
OPTION_DATA = field("tcp.options.data", "Data", FieldType.BYTES)
LEN = field("tcp.len", "TCP Segment Len")
PAYLOAD = field("tcp.payload", "TCP payload", FieldType.BYTES)

# Conversation analysis (generated: computed from earlier packets, not read from this one)
STREAM = field("tcp.stream", "Stream index")
SEQ = field("tcp.seq", "Sequence Number")
NXTSEQ = field("tcp.nxtseq", "Next Sequence Number")
ACK = field("tcp.ack", "Acknowledgment Number")
WINDOW_SIZE = field("tcp.window_size", "Calculated window size")
WINDOW_SCALE = field("tcp.window_size_scalefactor", "Window size scaling factor", FieldType.INT)
ANALYSIS = field("tcp.analysis", "SEQ/ACK analysis", FieldType.NONE)
ACKS_FRAME = field("tcp.analysis.acks_frame", "This is an ACK to the segment in frame")
ACK_RTT = field("tcp.analysis.ack_rtt", "The RTT to ACK the segment was",
                FieldType.RELATIVE_TIME)
BYTES_IN_FLIGHT = field("tcp.analysis.bytes_in_flight", "Bytes in flight")
ANALYSIS_FLAGS = field("tcp.analysis.flags", "TCP Analysis Flags", FieldType.NONE)
DUP_ACK_NUM = field("tcp.analysis.duplicate_ack_num", "Duplicate ACK #")
DUP_ACK_FRAME = field("tcp.analysis.duplicate_ack_frame", "Duplicate to the ACK in frame")
FLAG_FIELDS_ANALYSIS = {
    name: field(f"tcp.analysis.{name}", label, FieldType.NONE)
    for name, (label, _, _) in ANALYSIS_INFO.items()
}

# Reassembly
SEGMENT_DATA = field("tcp.segment_data", "TCP segment data", FieldType.BYTES)
REASSEMBLED_IN = field("tcp.reassembled_in", "Reassembled PDU in frame")
SEGMENTS = field("tcp.segments", "Reassembled TCP Segments", FieldType.NONE)
SEGMENT = field("tcp.segment", "TCP Segment")
SEGMENT_COUNT = field("tcp.segment.count", "Segment count")
REASSEMBLED_LENGTH = field("tcp.reassembled.length", "Reassembled TCP length")
REASSEMBLED_DATA = field("tcp.reassembled.data", "Reassembled TCP Data", FieldType.BYTES)
PDU_SIZE = field("tcp.pdu.size", "PDU Size")

FLAG_FIELDS = [FLAG_RES, FLAG_AE, FLAG_CWR, FLAG_ECE, FLAG_URG, FLAG_ACK, FLAG_PSH, FLAG_RST,
               FLAG_SYN, FLAG_FIN]


@R.dissector(PROTO)
def dissect_tcp(buf, pkt, tree):
    sport, dport = buf.u16(0), buf.u16(2)
    offset_flags = buf.u16(12)
    header_length = (offset_flags >> 12) * 4
    payload_length = max(buf.reported_length - header_length, 0)
    node = tree.add_protocol(
        PROTO, buf, 0, header_length,
        label=f"Transmission Control Protocol, Src Port: {sport}, Dst Port: {dport}, "
        f"Len: {payload_length}",
    )
    node.add(SRCPORT, 0, 2)
    node.add(DSTPORT, 2, 2)
    node.add(PORT, 0, 2, hidden=True)
    node.add(PORT, 2, 2, hidden=True)
    pkt.src_port, pkt.dst_port = sport, dport
    pkt.columns.set(protocol="TCP", info=f"{sport} → {dport}")
    node.add(SEQ_RAW, 4, 4)
    node.add(ACK_RAW, 8, 4)
    node.add(HDR_LEN, 12, 1, value=header_length)
    if header_length < 20:
        node.add_expert(Severity.ERROR,
                        f"Bogus TCP header length ({header_length}, must be at least 20)", 12, 1)
        pkt.columns.append_info("[Bogus TCP header length]")
        return None

    flag_bits = offset_flags & 0x0FFF
    names = [name for bit, name, _ in FLAG_BITS if name and flag_bits & bit]
    ordered = [n for n in COLUMN_ORDER if n in names]
    flags = node.add(FLAGS, 12, 2, value=flag_bits,
                     label=f"Flags: 0x{flag_bits:03x} ({', '.join(ordered) or 'none'})")
    for f in FLAG_FIELDS:
        flags.add(f, 12, 2)
    letters = "".join(letter if flag_bits & bit else "·" for bit, _, letter in FLAG_BITS)
    flags.add_generated(FLAGS_STR, letters)
    window = node.add(WINDOW, 14, 2).value
    node.add(CHECKSUM, 16, 2)
    node.add(URGENT, 18, 2)

    option_summary, window_shift = (_options(buf, node, header_length) if header_length > 20
                                    else ([], None))
    node.add_generated(LEN, payload_length)

    analysis = None
    if not pkt.in_error_packet and pkt.net_src is not None:
        analysis = pkt.state.setdefault("tcp", TcpAnalyzer()).analyze(
            pkt.frame.number, pkt.frame.timestamp_ns, pkt.net_src, sport, pkt.net_dst, dport,
            buf.u32(4), buf.u32(8), flag_bits, window, payload_length, window_shift)
        _analysis_tree(node, analysis, flag_bits)

    info = f"{sport} → {dport} [{', '.join(ordered)}]"
    if analysis is not None:
        info += f" Seq={analysis.seq}"
        if analysis.ack is not None:
            info += f" Ack={analysis.ack}"
        info += f" Win={analysis.window}"
    else:
        info += f" Win={window}"
    info += f" Len={payload_length}"
    if flag_bits & 0x002 and option_summary:
        info += " " + " ".join(option_summary)
    if analysis is not None and analysis.flags:
        info = " ".join(_info_label(analysis, f) for f in analysis.flags) + " " + info
    pkt.columns.set(info=info)
    pkt.data["tcp.analysis"] = analysis

    payload = None
    if payload_length:
        captured = max(buf.captured_length - header_length, 0)
        node.add(PAYLOAD, header_length, captured, label=f"TCP payload ({payload_length} bytes)")
        payload = buf.subset(header_length)
    # Reassembly needs the conversation analysis, and bytes that are the frame's own (not
    # e.g. a packet quoted inside an ICMP error).
    if analysis is not None and buf.data is pkt.frame.data:
        _reassemble(pkt, tree, node, analysis, payload, sport, dport, flag_bits, header_length)
    elif payload is not None:
        pkt.call_ports("tcp.port", (sport, dport), payload, tree, heuristics="tcp")
    if analysis is not None and analysis.flags and pkt.columns.info != info:
        # the protocol on top wrote the Info column: keep "[TCP Retransmission]" etc. in front
        flagged = " ".join(_info_label(analysis, f) for f in analysis.flags)
        if not pkt.columns.info.startswith(flagged):
            pkt.columns.set(info=f"{flagged} {pkt.columns.info}")
    return None


def _reassembler(pkt) -> TcpReassembler:
    r = pkt.state.get("tcp.reassembly")
    if r is None:
        r = pkt.state["tcp.reassembly"] = TcpReassembler(
            pkt.state.setdefault("changed_frames", set()))
    return r


def _reassemble(pkt, tree, node, a: FrameAnalysis, payload, sport, dport, flag_bits,
                header_length) -> None:
    """Hand the payload to the protocol on top, split or joined into whole messages."""
    r = _reassembler(pkt)
    number = pkt.frame.number
    if number <= r.last_frame:  # seen before: do what was worked out then
        parts = r.frames.get(number)
        if parts is None:  # wasn't reassembled the first time either
            if payload is not None:
                pkt.call_ports("tcp.port", (sport, dport), payload, tree, heuristics="tcp")
            return
        dissector = pkt.registry.get(r.protocols.get(a.stream, "")) or pkt.registry.get("data")
        _show_parts(pkt, tree, node, dissector, parts, payload, header_length)
        return

    r.last_frame = number
    name = r.protocols.get(a.stream)
    dissector = pkt.registry.get(name) if name else None
    if dissector is None and payload is not None:
        dissector = pkt.choose("tcp.port", (sport, dport), payload, heuristics="tcp")
    pdu_length = dissector.pdu_length if dissector is not None else None
    if pdu_length is not None and flag_bits & 0x010 and a.ack is not None:
        r.ack((a.stream, pkt.net_dst, dport), a.ack, pdu_length)
    if pdu_length is None:
        if payload is not None:
            pkt.run(dissector, payload, tree)
        return

    r.protocols.setdefault(a.stream, dissector.name)
    direction = (a.stream, pkt.net_src, sport)
    parts: list[Part] = []
    if payload is not None:
        if payload.captured_length < payload.reported_length:  # cut short by the snaplen
            r.skip(direction, a.seq, payload.reported_length)
            pkt.run(dissector, payload, tree)
            return
        start = payload.absolute(0)
        data = pkt.frame.data[start : start + payload.reported_length]
        parts = r.segment(number, direction, a.seq, data, start, pdu_length)
    if flag_bits & 0x001:  # FIN: a message lasting "until the connection closes" ends
        parts = r.close(number, direction, pdu_length)
    _show_parts(pkt, tree, node, dissector, parts, payload, header_length)


def _show_parts(pkt, tree, node, dissector, parts: list[Part], payload, header_length) -> None:
    tcp_info = pkt.columns.info
    infos: list[str] = []
    note = ""
    layers: list[str] = []

    def run(buf) -> None:
        pkt.columns.set(info=tcp_info)
        before = len(pkt.layers)
        pkt.run(dissector, buf, tree)
        layers.extend(x for x in pkt.layers[before:] if x not in layers)
        del pkt.layers[before:]
        infos.append(pkt.columns.info)

    for part in parts:
        kind = part.kind
        if kind == "pdu":
            if part.truncated:
                node.add_expert(Severity.NOTE, f"Message of {part.total:,} bytes is too big to "
                                f"reassemble (over {MAX_PDU >> 20} MiB): only its start is "
                                "decoded", header_length + part.start, part.length)
            run(payload.subset(part.start, part.length))
        elif kind == "done":
            data = part.data
            part.data = None  # memory: next time it's rebuilt from the capture
            if data is None:
                data = rebuild(part.pieces, pkt.state.get("frame_reader"))
            if data is None:
                node.add_expert(Severity.NOTE, "Reassembled message isn't available here")
                continue
            reassembled = pkt.add_source(data, f"Reassembled TCP ({len(data)} bytes)")
            _segments_tree(tree, reassembled, part)
            run(reassembled)
        elif kind == "retransmission":
            node.add(SEGMENT_DATA, header_length + part.start, part.length,
                     label=f"Retransmitted TCP segment data ({part.length} bytes)")
        elif kind == "waiting":
            node.add(SEGMENT_DATA, header_length + part.start, part.length,
                     label=f"TCP segment data ({part.length} bytes), out of order: decoded once "
                     "the missing data arrives")
            note = note or "[TCP segment of a reassembled PDU]"
        else:  # start, middle, oversized
            node.add(SEGMENT_DATA, header_length + part.start, part.length,
                     label=f"TCP segment data ({part.length} bytes)")
            if part.completed_in:
                node.add_generated(REASSEMBLED_IN, part.completed_in)
            if part.total:
                node.add_generated(PDU_SIZE, part.total)
            note = note or ("[Continuation of a large PDU]" if kind == "oversized"
                            else "[TCP segment of a reassembled PDU]")

    pkt.layers.extend(layers)
    if infos:
        shown = [i for i in infos if i != tcp_info] or [tcp_info]
        pkt.columns.set(info=", ".join(shown))
    else:
        pkt.columns.set(info=f"{tcp_info} {note}" if note else tcp_info)


def _segments_tree(tree, buf, part: Part) -> None:
    size = buf.reported_length
    pieces = part.pieces
    listing = ", ".join(f"#{p.frame}({p.length})" for p in pieces)
    segments = tree.add(SEGMENTS, 0, size, value=None, buffer=buf,
                        label=f"{len(pieces)} Reassembled TCP Segments ({size:,} bytes): {listing}")
    segments.generated = True
    offset = 0
    for p in pieces:
        segments.add(SEGMENT, offset, p.length, value=p.frame,
                     label=f"Frame: {p.frame}, payload: {offset}-{offset + p.length - 1} "
                     f"({p.length} bytes)")
        offset += p.length
    segments.add_generated(SEGMENT_COUNT, len(pieces))
    segments.add_generated(REASSEMBLED_LENGTH, size)
    segments.add(REASSEMBLED_DATA, 0, size)
    if part.truncated:
        segments.add_expert(Severity.NOTE, f"The message was bigger than {MAX_PDU >> 20} MiB: "
                            "only its first part was reassembled")


def _analysis_tree(node, a: FrameAnalysis, flag_bits: int) -> None:
    node.add_generated(STREAM, a.stream)
    node.add_generated(SEQ, a.seq, label=f"Sequence Number: {a.seq}    (relative sequence number)")
    if a.next_seq is not None:
        node.add_generated(NXTSEQ, a.next_seq,
                           label=f"Next Sequence Number: {a.next_seq}    "
                           "(relative sequence number)")
    if a.ack is not None:
        node.add_generated(ACK, a.ack, label=f"Acknowledgment Number: {a.ack}    "
                                             "(relative ack number)")
    node.add_generated(WINDOW_SIZE, a.window)
    scale_text = {SCALE_UNKNOWN: "-1 (unknown)", NO_SCALING: "-2 (no window scaling used)"}
    node.add_generated(WINDOW_SCALE, a.scale,
                       label=f"Window size scaling factor: {scale_text.get(a.scale, a.scale)}")
    if not (a.flags or a.acked_frame or a.bytes_in_flight is not None):
        return
    analysis = node.add_generated(ANALYSIS, None, label="SEQ/ACK analysis")
    if a.acked_frame:
        analysis.add_generated(ACKS_FRAME, a.acked_frame)
        if a.ack_rtt_ns is not None:
            analysis.add_generated(ACK_RTT, a.ack_rtt_ns)
    if a.bytes_in_flight is not None:
        analysis.add_generated(BYTES_IN_FLIGHT, a.bytes_in_flight)
    if not a.flags:
        return
    flags_node = analysis.add_generated(ANALYSIS_FLAGS, None, label="TCP Analysis Flags")
    for name in a.flags:
        label, severity, text = ANALYSIS_INFO[name]
        if name == "duplicate_ack":
            flags_node.add_generated(DUP_ACK_NUM, a.dup_ack_num)
            flags_node.add_generated(DUP_ACK_FRAME, a.dup_ack_frame)
            text = f"Duplicate ACK (#{a.dup_ack_num})"
        flag = flags_node.add_generated(FLAG_FIELDS_ANALYSIS[name], None, label=label)
        flag.add_expert(severity, text)


def _info_label(a: FrameAnalysis, name: str) -> str:
    if name == "duplicate_ack":
        return f"[TCP Dup ACK {a.dup_ack_frame}#{a.dup_ack_num}]"
    return f"[{ANALYSIS_INFO[name][0]}]"


def _options(buf, node, header_length) -> tuple[list[str], int | None]:
    """Show the options. Returns the SYN summary bits (MSS=1460 WS=256 SACK_PERM) and the
    window scale shift count (None without that option)."""
    size = header_length - 20
    options = node.add(OPTIONS, 20, size)
    names, summary = [], []
    window_shift = None
    offset = 20
    while offset < header_length:
        kind = buf.u8(offset)
        name = OPTION_NAMES.get(kind, f"Unknown ({kind})")
        if kind in (0, 1):  # EOL and NOP are a single byte
            opt = options.add_text(f"TCP Option - {name}", offset, 1)
            opt.add(OPTION_KIND, offset, 1)
            names.append(name)
            offset += 1
            if kind == 0:
                break
            continue
        length = buf.u8(offset + 1)
        if length < 2 or offset + length > header_length:
            options.add_expert(Severity.ERROR, f"TCP option {name} has bad length {length}",
                               offset + 1, 1)
            break
        opt = options.add_text(f"TCP Option - {name}", offset, length)
        opt.add(OPTION_KIND, offset, 1)
        opt.add(OPTION_LEN, offset + 1, 1)
        names.append(name)
        if kind == 2 and length == 4:
            mss = opt.add(MSS, offset + 2, 2).value
            opt.label += f": {mss} bytes"
            summary.append(f"MSS={mss}")
        elif kind == 3 and length == 3:
            shift = opt.add(WSCALE_SHIFT, offset + 2, 1).value
            window_shift = min(shift, 14)
            multiplier = 1 << window_shift
            opt.add_generated(WSCALE_MULTIPLIER, multiplier)
            opt.label += f": {shift} (multiply by {multiplier})"
            summary.append(f"WS={multiplier}")
        elif kind == 4:
            summary.append("SACK_PERM")
        elif kind == 5:
            edges = []
            for block in range(offset + 2, offset + length - 7, 8):
                left = opt.add(SACK_LE, block, 4).value
                right = opt.add(SACK_RE, block + 4, 4).value
                edges.append(f"{left}-{right}")
            opt.label += f" {' '.join(edges)}"
        elif kind == 8 and length == 10:
            tsval = opt.add(TSVAL, offset + 2, 4).value
            tsecr = opt.add(TSECR, offset + 6, 4).value
            opt.label += f": TSval {tsval}, TSecr {tsecr}"
        elif length > 2:
            opt.add(OPTION_DATA, offset + 2, length - 2)
        offset += length
    options.label = f"Options: ({size} bytes), " + ", ".join(names) if names else None
    return summary, window_shift


R.register("ip.proto", 6, "tcp")
