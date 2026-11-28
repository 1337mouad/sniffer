"""The dissection engine's building blocks: buffers, fields, tree nodes, error handling."""

import pytest

from sniffer.core.buffer import Buffer, OutOfBounds
from sniffer.core.engine import Session, dissect
from sniffer.core.fields import Base, Field, FieldRegistry, FieldType, bit_pattern
from sniffer.core.registry import REGISTRY
from sniffer.core.tree import Node, Severity

from packets import TS, dns_message, dns_question, ethernet, frame, ipv4, udp

# --- Buffer ------------------------------------------------------------------------------


def test_buffer_reads_big_and_little_endian_and_subsets():
    buf = Buffer(bytes(range(10)))
    assert buf.u16(0) == 0x0001
    assert buf.u32le(0) == 0x03020100
    sub = buf.subset(4, 3)
    assert sub.get_bytes(0, 3) == b"\x04\x05\x06"
    assert sub.absolute(0) == 4  # where the hex view should highlight
    with pytest.raises(OutOfBounds) as info:
        sub.u8(3)
    assert not info.value.captured


def test_buffer_tells_snaplen_cut_from_malformed():
    buf = Buffer(bytes(10), reported_length=100)  # a 100-byte packet, 10 bytes captured
    with pytest.raises(OutOfBounds) as info:
        buf.u8(50)
    assert info.value.captured  # inside the packet, just not captured
    with pytest.raises(OutOfBounds) as info:
        buf.u8(100)
    assert not info.value.captured  # beyond the packet itself


def test_subset_is_clamped_to_its_parent():
    buf = Buffer(bytes(10))
    assert buf.subset(4, 100).reported_length == 6
    with pytest.raises(OutOfBounds):
        buf.subset(11)


# --- Fields ------------------------------------------------------------------------------


def test_field_value_formatting():
    assert Field("t.p", "Protocol", strings={6: "TCP"}).format_value(6) == "TCP (6)"
    assert Field("t.p", "Protocol", strings={6: "TCP"}).format_value(9) == "Unknown (9)"
    assert Field("t.id", "ID", base=Base.HEX_DEC).format_value(0x1234, 2) == "0x1234 (4660)"
    assert Field("t.c", "Checksum", base=Base.HEX).format_value(0xAB, 2) == "0x00ab"
    assert Field("t.l", "Length", unit=" bytes").format_value(20) == "20 bytes"
    assert Field("t.f", "Syn", FieldType.BOOL, bitmask=0x02).format_value(True) == "Set"
    assert Field("t.t", "Delta", FieldType.RELATIVE_TIME).format_value(1_500_000_000) == (
        "1.500000000 seconds")
    long = Field("t.d", "Data", FieldType.BYTES).format_value(bytes(40))
    assert long.endswith("…") and len(long) == 65


def test_bad_field_definitions_are_rejected():
    with pytest.raises(ValueError):
        Field("Bad Name", "x")
    with pytest.raises(ValueError):
        Field("t.s", "s", FieldType.STRING, bitmask=1)


def test_registry_accepts_identical_redefinition_but_not_conflicts():
    registry = FieldRegistry()
    first = registry.register(Field("t.a", "A"))
    assert registry.register(Field("t.a", "A")) is first
    with pytest.raises(ValueError, match="already defined"):
        registry.register(Field("t.a", "Something else"))


def test_builtin_fields_use_wireshark_names():
    Session()  # loads the built-in dissectors
    from sniffer.core.fields import FIELDS

    for name in ("ip.src", "ipv6.dst", "tcp.flags.syn", "udp.port", "dns.qry.name",
                 "dhcp.option.hostname", "arp.opcode", "eth.addr", "frame.protocols"):
        assert name in FIELDS


def test_bit_pattern():
    assert bit_pattern(0x02, 0x02, 8) == ".... ..1."
    assert bit_pattern(0x40, 0xF0, 8) == "0100 ...."
    assert bit_pattern(0x0010, 0x0010, 16) == ".... .... ...1 ...."


# --- Tree nodes -----------------------------------------------------------------------------


def test_nodes_read_their_value_and_render_like_wireshark():
    root = Node(buffer=Buffer(bytes([0x45, 0x00])))
    version = root.add(Field("t.version", "Version", bitmask=0xF0), 0, 1)
    assert version.value == 4
    assert version.text == "0100 .... = Version: 4"
    flag = root.add(Field("t.flag", "Flag", FieldType.BOOL, bitmask=0x01), 0, 1)
    assert flag.value is True and flag.text == ".... ...1 = Flag: Set"
    hidden = root.add(Field("t.raw", "Raw"), 0, 2, hidden=True)
    assert hidden.value == 0x4500
    assert root.add_generated(Field("t.gen", "Generated"), 7).text == "[Generated: 7]"
    assert root.add_expert(Severity.WARNING, "Look here").text == "[Look here]"
    assert root.find("t.version") is version
    assert [n.abbrev for n in root.walk()][:3] == ["t.version", "t.flag", "t.raw"]


# --- Engine -----------------------------------------------------------------------------------


@pytest.fixture
def buggy_dissector():
    proto = Field("buggy", "Buggy protocol", FieldType.PROTOCOL, short_name="BUGGY")

    @REGISTRY.dissector(proto)
    def broken(buf, pkt, tree):
        tree.add_protocol(proto, buf)
        raise KeyError("oops")

    REGISTRY.register("udp.port", 4242, "buggy")
    yield
    REGISTRY.table("udp.port").remove(4242)
    REGISTRY.dissectors.pop("buggy")


def test_a_dissector_bug_becomes_expert_info_instead_of_a_crash(buggy_dissector):
    d = dissect(frame(ethernet(ipv4(udp(5000, 4242, b"x"), 17), 0x0800)))
    (expert,) = d.experts
    assert expert.severity is Severity.ERROR
    assert "Dissector bug in BUGGY: KeyError" in expert.label
    assert d.value("udp.dstport") == 4242  # the layers before it are intact


def test_session_adds_relative_and_delta_times():
    data = ethernet(ipv4(udp(1, 2), 17), 0x0800)
    session = Session()
    first = session.dissect(frame(data, number=1, timestamp_ns=TS))
    second = session.dissect(frame(data, number=2, timestamp_ns=TS + 1_500_000_000))
    assert first.relative_ns == 0
    assert second.relative_ns == 1_500_000_000
    assert second.value("frame.time_delta") == 1_500_000_000
    assert dissect(frame(data)).find("frame.time_relative") is None  # no capture context


def test_frame_layer_and_protocol_list():
    d = dissect(frame(ethernet(ipv4(udp(1, 2, b"hi"), 17), 0x0800), number=7))
    assert d.protocols == "frame:eth:ip:udp:data"
    assert d.value("frame.protocols") == d.protocols
    assert d.value("frame.number") == 7
    assert d.tree.children[0].text.startswith("Frame 7: 44 bytes on wire (352 bits)")


def test_snaplen_cut_is_a_warning_not_malformed():
    msg = dns_message(1, 0x0100, [dns_question("a-rather-long-name.example.com", 1)])
    data = ethernet(ipv4(udp(5000, 53, msg), 17), 0x0800)
    d = dissect(frame(data[:50], original_length=len(data)))
    (expert,) = d.experts
    assert expert.severity is Severity.WARNING
    assert expert.label == "Packet size limited during capture: DNS truncated"
    assert not d.malformed


def test_lying_length_fields_are_malformed():
    header_only = dns_message(1, 0x0100)[:4] + b"\x00\x01" + bytes(6)  # claims 1 question, has none
    d = dissect(frame(ethernet(ipv4(udp(5000, 53, header_only), 17), 0x0800)))
    assert d.malformed
    assert any(e.label == "Malformed Packet: DNS" for e in d.experts)
    assert d.columns.info.endswith("[Malformed Packet]")


def test_endless_tunnels_hit_the_depth_limit():
    packet = udp(1, 2)
    for _ in range(40):
        packet = ipv4(packet, 4)  # IP in IP in IP ...
    d = dissect(frame(ethernet(packet, 0x0800)))
    assert any("Too many protocol layers" in e.label for e in d.experts)
