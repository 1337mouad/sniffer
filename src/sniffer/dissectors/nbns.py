"""NetBIOS Name Service (RFC 1001/1002), UDP port 137: Windows' older way of finding
computers by name on the local network, still used next to LLMNR and mDNS.

The message layout is DNS's, but names are "first-level encoded": 16 bytes (a 15-character
name padded with spaces, plus a type byte) with each half-byte written as a letter from
'A'. Registrations and answers teach which address a computer name has.
"""

from __future__ import annotations

from ipaddress import IPv4Address

from sniffer.core.buffer import DissectionError
from sniffer.core.fields import Base, FieldType, field, protocol
from sniffer.core.registry import REGISTRY
from sniffer.core.tree import Severity

R = REGISTRY

OPCODES = {0: "Name query", 5: "Registration", 6: "Release", 7: "Wait for acknowledgment",
           8: "Refresh", 9: "Refresh (alternate)", 15: "Multi-homed registration"}
RCODES = {0: "No error", 1: "Format error", 2: "Server failure", 3: "Name does not exist",
          4: "Unsupported request", 5: "Refused", 6: "Active error", 7: "Name in conflict"}
TYPES = {0x20: "NB", 0x21: "NBSTAT", 0x01: "A", 0x02: "NS", 0x0A: "NULL"}
SUFFIXES = {0x00: "Workstation/Redirector", 0x03: "Messenger service", 0x06: "RAS Server",
            0x1B: "Domain Master Browser", 0x1C: "Domain Controllers", 0x1D: "Master Browser",
            0x1E: "Browser Election Service", 0x20: "Server service", 0x21: "RAS Client"}
NODE_TYPES = {0: "B-node", 1: "P-node", 2: "M-node", 3: "H-node"}

PROTO = protocol("nbns", "NetBIOS Name Service", "NBNS")
ID = field("nbns.id", "Transaction ID", base=Base.HEX)
FLAGS = field("nbns.flags", "Flags", base=Base.HEX)
F_RESPONSE = field("nbns.flags.response", "Response", FieldType.BOOL, bitmask=0x8000,
                   strings={0: "Message is a query", 1: "Message is a response"})
F_OPCODE = field("nbns.flags.opcode", "Opcode", bitmask=0x7800, strings=OPCODES)
F_AA = field("nbns.flags.authoritative", "Authoritative", FieldType.BOOL, bitmask=0x0400)
F_TC = field("nbns.flags.truncated", "Truncated", FieldType.BOOL, bitmask=0x0200)
F_RD = field("nbns.flags.recdesired", "Recursion desired", FieldType.BOOL, bitmask=0x0100)
F_RA = field("nbns.flags.recavail", "Recursion available", FieldType.BOOL, bitmask=0x0080)
F_BROADCAST = field("nbns.flags.broadcast", "Broadcast", FieldType.BOOL, bitmask=0x0010)
F_RCODE = field("nbns.flags.rcode", "Reply code", bitmask=0x000F, strings=RCODES)
QUESTIONS = field("nbns.count.queries", "Questions")
ANSWERS = field("nbns.count.answers", "Answer RRs")
AUTHORITY = field("nbns.count.auth_rr", "Authority RRs")
ADDITIONAL = field("nbns.count.add_rr", "Additional RRs")
NAME = field("nbns.name", "Name", FieldType.STRING)
TYPE = field("nbns.type", "Type", strings=TYPES)
CLASS = field("nbns.class", "Class", strings={1: "IN"})
TTL = field("nbns.ttl", "Time to live", unit=" seconds")
DATA_LENGTH = field("nbns.data_length", "Data length")
NB_FLAGS = field("nbns.nb_flags", "Name flags", base=Base.HEX)
NB_GROUP = field("nbns.nb_flags.group", "Name type", FieldType.BOOL, bitmask=0x8000,
                 strings={0: "Unique name", 1: "Group name"})
NB_ONT = field("nbns.nb_flags.ont", "ONT", bitmask=0x6000, strings=NODE_TYPES)
ADDR = field("nbns.addr", "Addr", FieldType.IPV4)
NAME_COUNT = field("nbns.number_of_names", "Number of names")
NETBIOS_NAME = field("nbns.netbios_name", "Name", FieldType.STRING)
NAME_FLAGS = field("nbns.name_flags", "Name flags", base=Base.HEX)
UNIT_ID = field("nbns.unit_id", "Unit ID", FieldType.MAC)
RDATA = field("nbns.data", "Data", FieldType.BYTES)


def decode_name(encoded: bytes) -> tuple[str, int]:
    """First-level NetBIOS decoding: 32 letters -> (name, type suffix)."""
    if len(encoded) != 32:
        return encoded.decode("ascii", "replace"), -1
    raw = bytes((((encoded[i] - 0x41) & 0x0F) << 4) | ((encoded[i + 1] - 0x41) & 0x0F)
                for i in range(0, 32, 2))
    return raw[:15].decode("latin-1").rstrip(" "), raw[15]


def show_name(name: str, suffix: int) -> str:
    return name if suffix < 0 else f"{name}<{suffix:02x}>"


def _read_name(buf, offset: int) -> tuple[str, str, int, int]:
    """(shown name, plain name, suffix, offset after the name). Follows one pointer."""
    length = buf.u8(offset)
    if length & 0xC0 == 0xC0:  # a pointer, like DNS compression (usually to offset 12)
        target = buf.u16(offset) & 0x3FFF
        if target >= offset:
            raise DissectionError("NetBIOS name pointer points forward")
        shown, plain, suffix, _ = _read_name(buf, target)
        return shown, plain, suffix, offset + 2
    if length == 0:
        return "<Root>", "", -1, offset + 1
    plain, suffix = decode_name(buf.get_bytes(offset + 1, length))
    position = offset + 1 + length
    scope = []
    while True:  # an optional NetBIOS scope, as DNS-style labels
        label_length = buf.u8(position)
        if label_length == 0:
            position += 1
            break
        if label_length & 0xC0:
            position += 2
            break
        scope.append(buf.get_bytes(position + 1, label_length).decode("ascii", "replace"))
        position += 1 + label_length
    shown = show_name(plain, suffix) + ("." + ".".join(scope) if scope else "")
    return shown, plain, suffix, position


@R.dissector(PROTO)
def dissect_nbns(buf, pkt, tree):
    node = tree.add_protocol(PROTO, buf)
    node.add(ID, 0, 2)
    flags = buf.u16(2)
    response = bool(flags & 0x8000)
    opcode = (flags >> 11) & 0x0F
    rcode = flags & 0x000F
    flag_node = node.add(FLAGS, 2, 2)
    for f in (F_RESPONSE, F_OPCODE, F_AA, F_TC, F_RD, F_RA, F_BROADCAST, F_RCODE):
        flag_node.add(f, 2, 2)
    counts = [node.add(f, 4 + 2 * i, 2).value
              for i, f in enumerate((QUESTIONS, ANSWERS, AUTHORITY, ADDITIONAL))]
    position = 12
    summary = []
    if counts[0]:
        queries = node.add_text("Queries", position, 0)
        for _ in range(min(counts[0], 64)):
            start = position
            shown, _, _, position = _read_name(buf, position)
            rtype = buf.u16(position)
            item = queries.add_text(f"{shown}: type {TYPES.get(rtype, rtype)}, class IN", start,
                                    position + 4 - start)
            item.add(NAME, start, position - start, value=shown)
            item.add(TYPE, position, 2)
            item.add(CLASS, position + 2, 2)
            position += 4
            summary.append(f"{TYPES.get(rtype, rtype)} {shown}")
        queries.length = position - queries.offset
    sections = (("Answers", counts[1]), ("Authoritative nameservers", counts[2]),
                ("Additional records", counts[3]))
    for title, count in sections:
        if not count:
            continue
        section = node.add_text(title, position, 0)
        for _ in range(min(count, 64)):
            position, text = _record(buf, pkt, section, position, response, rcode)
            summary.append(text)
        section.length = position - section.offset

    operation = OPCODES.get(opcode, f"Unknown operation {opcode}")
    if response:
        operation += " response"
        if rcode:
            operation += f", {RCODES.get(rcode, rcode)}"
    info = f"{operation} {', '.join(dict.fromkeys(summary))}".rstrip()
    pkt.columns.set(protocol="NBNS", info=info)
    return position


def _record(buf, pkt, section, position, response: bool, rcode: int) -> tuple[int, str]:
    start = position
    shown, plain, suffix, position = _read_name(buf, position)
    rtype, rclass = buf.u16(position), buf.u16(position + 2)
    length = buf.u16(position + 8)
    item = section.add_text(f"{shown}: type {TYPES.get(rtype, rtype)}, class "
                            f"{'IN' if rclass == 1 else rclass}", start, position + 10 + length
                            - start)
    item.add(NAME, start, position - start, value=shown)
    item.add(TYPE, position, 2)
    item.add(CLASS, position + 2, 2)
    item.add(TTL, position + 4, 4)
    item.add(DATA_LENGTH, position + 8, 2)
    data = position + 10
    end = data + length
    text = f"{TYPES.get(rtype, rtype)} {shown}"
    if rtype == 0x20:  # NB: (flags, address) pairs
        addresses = []
        for entry in range(data, end - 5, 6):
            flags = item.add(NB_FLAGS, entry, 2)
            flags.add(NB_GROUP, entry, 2)
            flags.add(NB_ONT, entry, 2)
            address = item.add(ADDR, entry + 2, 4).value
            addresses.append(str(address))
            group = buf.u16(entry) & 0x8000
            if not group and suffix in (0x00, 0x20) and not rcode and not pkt.in_error_packet:
                _learn(pkt, address, plain)
        if response and addresses:
            text = f"NB {', '.join(addresses)}"
    elif rtype == 0x21 and length:  # NBSTAT: the names a computer has, and its MAC
        count = item.add(NAME_COUNT, data, 1).value
        entry = data + 1
        for _ in range(count):
            if entry + 18 > end:
                break
            name, entry_suffix = buf.get_bytes(entry, 15), buf.u8(entry + 15)
            label = show_name(name.decode("latin-1").rstrip(), entry_suffix)
            meaning = SUFFIXES.get(entry_suffix, "")
            sub = item.add(NETBIOS_NAME, entry, 16, value=label,
                           label=f"Name: {label}" + (f" ({meaning})" if meaning else ""))
            sub.add(NAME_FLAGS, entry + 16, 2)
            entry += 18
        if entry + 6 <= end:
            item.add(UNIT_ID, entry, 6)
    elif length:
        item.add(RDATA, data, length)
    if end > buf.reported_length:
        item.add_expert(Severity.WARNING, "Record data runs past the end of the packet")
    return end, text


def _learn(pkt, address: IPv4Address, name: str) -> None:
    if name and address != IPv4Address("0.0.0.0"):
        pkt.state.setdefault("names", {}).setdefault(str(address), name)


R.register("udp.port", 137, "nbns")
