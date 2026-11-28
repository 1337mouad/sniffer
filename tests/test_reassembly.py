"""TCP reassembly: messages split over segments, several messages per segment,
retransmissions, out-of-order and lost segments, oversized and "until close" messages."""

import struct

from sniffer.core.engine import Session, dissect
from sniffer.core.frame import Frame
from sniffer.core.store import PacketStore
from sniffer.dissectors import tcp_reassembly
from sniffer.dissectors.tcp_reassembly import Piece, TcpReassembler
from sniffer.fileio import PcapngWriter

from packets import TS, dns_message, dns_question, ethernet, ipv4, tcp

PSH, ACK, FIN = 0x08, 0x10, 0x01
DIRECTION = (0, "10.0.0.1", 50000)


def prefixed(data) -> int | None:
    """A 2-byte length prefix, like DNS over TCP."""
    return 2 + int.from_bytes(data[:2]) if len(data) >= 2 else None


def message(body: bytes) -> bytes:
    return struct.pack(">H", len(body)) + body


def kinds(parts):
    return [(p.kind, p.start, p.length) for p in parts]


# --- the reassembler on its own -------------------------------------------------------------


def test_whole_messages_in_one_segment():
    r = TcpReassembler()
    data = message(b"a" * 10) + message(b"b" * 5)
    parts = r.segment(1, DIRECTION, 1, data, 54, prefixed)
    assert kinds(parts) == [("pdu", 0, 12), ("pdu", 12, 7)]


def test_message_over_three_segments():
    r = TcpReassembler()
    body = bytes(range(100))
    data = message(body)  # 102 bytes
    p1 = r.segment(1, DIRECTION, 1, data[:40], 54, prefixed)
    p2 = r.segment(2, DIRECTION, 41, data[40:80], 54, prefixed)
    p3 = r.segment(3, DIRECTION, 81, data[80:] + message(b"next"), 54, prefixed)
    assert kinds(p1) == [("start", 0, 40)]
    assert kinds(p2) == [("middle", 0, 40)]
    assert kinds(p3) == [("done", 0, 22), ("pdu", 22, 6)]
    done = p3[0]
    assert done.data == data
    assert done.pieces == (Piece(1, 54, 40), Piece(2, 54, 40), Piece(3, 54, 22))
    assert p1[0].completed_in == p2[0].completed_in == 3
    assert p1[0].total == 102


def test_length_prefix_alone_in_a_segment():
    """Windows sends DNS over TCP's 2-byte length in its own segment."""
    r = TcpReassembler()
    body = b"x" * 29
    assert kinds(r.segment(1, DIRECTION, 1, struct.pack(">H", 29), 54, prefixed)) == [
        ("start", 0, 2)]
    parts = r.segment(2, DIRECTION, 3, body, 54, prefixed)
    assert kinds(parts) == [("done", 0, 29)]
    assert parts[0].data == message(body)


def test_one_byte_then_the_rest():
    r = TcpReassembler()
    data = message(b"hello")
    assert r.segment(1, DIRECTION, 1, data[:1], 54, prefixed)[0].kind == "start"
    assert r.segment(2, DIRECTION, 2, data[1:], 54, prefixed)[0].data == data


def test_retransmission_does_not_disturb_the_message():
    r = TcpReassembler()
    data = message(b"z" * 50)
    r.segment(1, DIRECTION, 1, data[:20], 54, prefixed)
    assert kinds(r.segment(2, DIRECTION, 1, data[:20], 54, prefixed)) == [
        ("retransmission", 0, 20)]
    assert r.segment(3, DIRECTION, 21, data[20:], 54, prefixed)[0].data == data


def test_overlapping_retransmission_uses_only_the_new_bytes():
    r = TcpReassembler()
    data = message(b"q" * 30)
    r.segment(1, DIRECTION, 1, data[:20], 54, prefixed)
    parts = r.segment(2, DIRECTION, 11, data[10:], 54, prefixed)  # 10 old bytes, 12 new
    assert kinds(parts) == [("retransmission", 0, 10), ("done", 10, 12)]
    assert parts[1].data == data
    assert parts[1].pieces[-1] == Piece(2, 64, 12)


def test_out_of_order_segment_waits_for_the_gap():
    r = TcpReassembler()
    data = message(b"o" * 58)  # 60 bytes in three segments of 20, the last arrives second
    r.segment(1, DIRECTION, 1, data[:20], 54, prefixed)
    early = r.segment(2, DIRECTION, 41, data[40:], 54, prefixed)
    assert kinds(early) == [("waiting", 0, 20)]
    filler = r.segment(3, DIRECTION, 21, data[20:40], 54, prefixed)
    # the message completes with frame 2's bytes, but it's shown in frame 3, which
    # filled the gap (frame 2 was already shown, as "waiting")
    assert kinds(filler) == [("middle", 0, 20), ("done", 0, 20)]
    done = filler[1]
    assert done.data == data
    assert done.pieces == (Piece(1, 54, 20), Piece(3, 54, 20), Piece(2, 54, 20))
    assert kinds(r.frames[2]) == [("middle", 0, 20)]
    assert r.frames[2][0].completed_in == 3
    assert r.frames[1][0].completed_in == filler[0].completed_in == 3
    assert r.changed == {2}


def test_lost_segment_is_skipped_once_the_receiver_acks_past_it():
    r = TcpReassembler()
    r.segment(1, DIRECTION, 1, message(b"a" * 8)[:5], 54, prefixed)  # start of a message
    r.segment(2, DIRECTION, 31, message(b"b" * 8), 54, prefixed)  # 20 bytes before it missing
    assert r.frames[2][0].kind == "waiting"
    r.ack(DIRECTION, 41, prefixed)  # the receiver had everything up to 41
    assert kinds(r.frames[2]) == [("pdu", 0, 10)]
    assert r.frames[1][0].completed_in == 0  # that message never completed
    # the stream carries on from there
    assert kinds(r.segment(3, DIRECTION, 41, message(b"c"), 54, prefixed)) == [("pdu", 0, 3)]


def test_ack_inside_the_gap_keeps_waiting():
    r = TcpReassembler()
    r.segment(1, DIRECTION, 1, message(b"a"), 54, prefixed)
    r.segment(2, DIRECTION, 20, message(b"b"), 54, prefixed)
    r.ack(DIRECTION, 4, prefixed)  # only acknowledges what we have
    assert r.frames[2][0].kind == "waiting"


def test_too_many_early_segments_give_up_the_gap(monkeypatch):
    monkeypatch.setattr(tcp_reassembly, "MAX_EARLY_SEGMENTS", 3)
    r = TcpReassembler()
    r.segment(1, DIRECTION, 1, message(b"a"), 54, prefixed)
    seq = 100
    for frame in range(2, 6):
        r.segment(frame, DIRECTION, seq, message(b"b"), 54, prefixed)
        seq += 3
    # the 4th early segment gives up the gap: all four messages show in frame 5
    assert all(kinds(r.frames[f]) == [("middle", 0, 3)] for f in range(2, 5))
    assert [p.kind for p in r.frames[5]] == ["pdu", "done", "done", "done"]
    assert [p.pieces[0].frame for p in r.frames[5][1:]] == [2, 3, 4]


def test_oversized_message_decodes_its_start_and_skips_the_rest(monkeypatch):
    monkeypatch.setattr(tcp_reassembly, "MAX_PDU", 100)
    r = TcpReassembler()
    big = message(b"B" * 298)  # 300 bytes
    first = r.segment(1, DIRECTION, 1, big[:150], 54, prefixed)
    assert kinds(first) == [("pdu", 0, 150)]
    assert first[0].truncated and first[0].total == 300
    assert kinds(r.segment(2, DIRECTION, 151, big[150:250], 54, prefixed)) == [
        ("oversized", 0, 100)]
    tail = r.segment(3, DIRECTION, 251, big[250:] + message(b"ok"), 54, prefixed)
    assert kinds(tail) == [("oversized", 0, 50), ("pdu", 50, 4)]


def until_close(data):
    """A message whose length isn't known up front: it ends when the connection closes."""
    return None if data[:1] == b"U" else len(data)


def test_message_until_the_connection_closes():
    r = TcpReassembler()
    r.segment(1, DIRECTION, 1, b"U" + b"1" * 9, 54, until_close)
    r.segment(2, DIRECTION, 11, b"2" * 10, 54, until_close)
    r.segment(3, DIRECTION, 21, b"3" * 5, 54, until_close)
    parts = r.close(3, DIRECTION, until_close)
    assert [p.kind for p in parts] == ["middle", "done"]
    assert parts[1].data == b"U" + b"1" * 9 + b"2" * 10 + b"3" * 5
    assert r.frames[1][0].completed_in == 3


def test_fin_with_a_known_length_message_incomplete_drops_it():
    r = TcpReassembler()
    r.segment(1, DIRECTION, 1, message(b"x" * 10)[:5], 54, prefixed)
    assert r.close(2, DIRECTION, prefixed) == []
    assert r.frames[1][0].completed_in == 0


# --- through the TCP dissector (DNS over TCP) ----------------------------------------------

CLIENT, SERVER = ("10.0.0.1", 50000), ("10.0.0.2", 53)
QUERY = dns_message(0x1234, 0x0100, [dns_question("example.com", 1)])
QUERY2 = dns_message(0x5678, 0x0100, [dns_question("example.org", 28)])


def segment(number, payload, seq, *, from_client=True, flags=PSH | ACK, ack=1):
    (src, sport), (dst, dport) = (CLIENT, SERVER) if from_client else (SERVER, CLIENT)
    data = ethernet(ipv4(tcp(sport, dport, flags, payload, seq=seq, ack=ack), 6, src=src,
                         dst=dst), 0x0800)
    return Frame(number, TS + number * 1_000_000, data, len(data), 1)


def windows_style():
    """The DNS length in its own segment, then the message (what Windows does)."""
    return [
        segment(1, struct.pack(">H", len(QUERY)), 1001),
        segment(2, QUERY, 1003),
    ]


def test_dns_over_tcp_reassembled_from_two_segments():
    session = Session()
    frames = windows_style()
    first, second = (session.dissect(f) for f in frames)
    assert first.columns.info.endswith("[TCP segment of a reassembled PDU]")
    assert first.columns.protocol == "TCP"
    assert first.value("tcp.reassembled_in") is None  # not known yet the first time
    assert first.protocols == "frame:eth:ip:tcp"
    again = session.dissect_at(frames[0], relative_ns=0, delta_ns=0)
    assert again.value("tcp.reassembled_in") == 2

    assert second.columns.protocol == "DNS"
    assert second.columns.info == "Standard query 0x1234 A example.com"
    assert second.protocols == "frame:eth:ip:tcp:dns"
    assert second.value("dns.qry.name") == "example.com"
    assert second.value("tcp.segment.count") == 2
    assert second.values("tcp.segment") == [1, 2]
    assert second.value("tcp.reassembled.length") == len(QUERY) + 2
    [source] = second.sources
    assert source.name == f"Reassembled TCP ({len(QUERY) + 2} bytes)"
    assert source.data == struct.pack(">H", len(QUERY)) + QUERY
    assert second.find("dns.qry.name").buffer.data is source.data
    assert not second.malformed


def test_two_dns_messages_in_one_segment():
    d = Session().dissect(segment(1, message(QUERY) + message(QUERY2), 1001))
    assert d.columns.info == ("Standard query 0x1234 A example.com, "
                              "Standard query 0x5678 AAAA example.org")
    assert d.protocols == "frame:eth:ip:tcp:dns"
    assert d.values("dns.qry.name") == ["example.com", "example.org"]


def test_retransmitted_dns_segment_is_not_dissected_again():
    session = Session()
    session.dissect(segment(1, message(QUERY), 1001))
    again = session.dissect(segment(2, message(QUERY), 1001))
    assert again.find("dns") is None
    assert "Retransmitted TCP segment data" in again.find("tcp.segment_data").text


def write(path, frames):
    with PcapngWriter(path) as writer:
        for f in frames:
            writer.write(f)
    return path


def test_store_rebuilds_reassembled_messages_from_the_file(tmp_path):
    store = PacketStore.open(write(tmp_path / "dns.pcapng", windows_style()))
    try:
        store.analyze()
        again = store.dissect(1)  # not the first pass: the bytes come from the file
        assert again.columns.info == "Standard query 0x1234 A example.com"
        assert again.sources[0].data == message(QUERY)
        first = store.dissect(0)
        assert first.value("tcp.reassembled_in") == 2
    finally:
        store.close()


def test_store_out_of_order_row_is_refreshed(tmp_path):
    whole = message(QUERY)
    frames = [
        segment(1, whole[:10], 1001),
        segment(2, whole[20:], 1021),  # arrives before the bytes 10..20
        segment(3, whole[10:20], 1011),
    ]
    store = PacketStore.open(write(tmp_path / "ooo.pcapng", frames))
    try:
        store.row(0)
        assert store.row(1).info.endswith("[TCP segment of a reassembled PDU]")
        row = store.row(2)  # fills the gap: the message is shown here
        assert row.protocol == "DNS"
        assert row.info == "[TCP Out-Of-Order] Standard query 0x1234 A example.com"
        assert store.row(1).info.endswith("[TCP segment of a reassembled PDU]")  # recomputed
        assert store.dissect(1).value("tcp.reassembled_in") == 3
        assert store.dissect(2).value("tcp.segment.count") == 3
        assert store.dissect(2).sources[0].data == whole  # rebuilt from the file
    finally:
        store.close()


def test_response_tail_arriving_before_its_start():
    """Seen in a real capture: a server's last 5 bytes arrived before the rest."""
    from conversation import Conversation

    body = b"<html>" + b"x" * 900 + b"</html>"
    response = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\n"
                + f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n\r\n")
    c = Conversation()
    c.send(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
    start = c.next_seq[False]
    tail = c.raw(response[-5:], from_client=False, seq=start + len(response) - 5)
    rest = c.raw(response[:-5], from_client=False, seq=start)
    session = Session()  # one pass, like the command line: no re-reading frames
    frames = [session.dissect(f) for f in c.frames]
    assert frames[tail - 1].columns.info.endswith("[TCP segment of a reassembled PDU]")
    shown = frames[rest - 1]
    assert shown.columns.info.endswith("HTTP/1.1 200 OK  (text/html)")
    assert shown.value("http.file_data") == body
    assert shown.value("http.request_in") == 4
    again = session.dissect_at(c.frames[tail - 1], relative_ns=0, delta_ns=0)
    assert again.value("tcp.reassembled_in") == rest


def test_single_frame_dissect_shows_a_split_message():
    d = dissect(segment(1, struct.pack(">H", 500) + bytes(20), 1001))
    assert not d.malformed
    assert d.columns.info.endswith("[TCP segment of a reassembled PDU]")
