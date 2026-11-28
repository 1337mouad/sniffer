"""NTP, SSDP and NetBIOS Name Service."""

import struct

from sniffer.core.engine import Session
from sniffer.core.frame import Frame
from sniffer.dissectors.nbns import decode_name
from sniffer.dissectors.ntp import ntp_time_ns
from sniffer.filter import compile_filter

from packets import TS, ethernet, ipv4, udp


def datagram(number, payload, src, sport, dst, dport):
    data = ethernet(ipv4(udp(sport, dport, payload), 17, src=src, dst=dst), 0x0800)
    return Frame(number, TS + number * 1_000_000, data, len(data), 1)


def dissect_all(frames):
    session = Session()
    return session, [session.dissect(f) for f in frames]


# --- NTP --------------------------------------------------------------------------------------

UNIX_1700000000_AND_A_HALF = ((1_700_000_000 + 2_208_988_800) << 32) | 0x80000000


def ntp(flags, *, stratum=0, poll=0, precision=0, refid=b"\x00" * 4, origin=0, receive=0,
        transmit=0):
    return (struct.pack(">BBbb", flags, stratum, poll, precision) + struct.pack(">II", 0x18, 0x30)
            + refid + struct.pack(">QQQQ", 0, origin, receive, transmit))


def test_ntp_timestamps():
    assert ntp_time_ns(UNIX_1700000000_AND_A_HALF) == 1_700_000_000_500_000_000
    # a small seconds value is 2036 or later (NTP's era 1), not 1900
    assert ntp_time_ns(100 << 32) == (100 + (1 << 32) - 2_208_988_800) * 1_000_000_000


def test_ntp_request_and_reply_are_paired():
    request = ntp(0x23, transmit=UNIX_1700000000_AND_A_HALF)
    reply = ntp(0x24, stratum=2, poll=3, precision=-23, refid=bytes([192, 168, 1, 1]),
                origin=UNIX_1700000000_AND_A_HALF, receive=UNIX_1700000000_AND_A_HALF,
                transmit=UNIX_1700000000_AND_A_HALF)
    frames = [datagram(1, request, "10.0.0.5", 50123, "162.159.200.1", 123),
              datagram(5, reply, "162.159.200.1", 123, "10.0.0.5", 50123)]
    session, (client, server) = dissect_all(frames)
    assert client.columns.protocol == "NTP"
    assert client.columns.info == "NTP Version 4, client"
    assert client.value("ntp.xmt") == 1_700_000_000_500_000_000
    assert client.find("ntp.org").text == "Origin Timestamp: (0) NULL"
    assert server.columns.info == "NTP Version 4, server"
    assert server.value("ntp.refid") == "192.168.1.1"
    assert server.value("ntp.stratum") == 2
    assert server.value("ntp.request_in") == 1
    assert server.value("ntp.delta_time") == 4_000_000
    assert "Peer Polling Interval: 3 (8 seconds)" in [n.text for n in server.walk()]
    again = session.dissect_at(frames[0], relative_ns=0, delta_ns=0)
    assert again.value("ntp.response_in") == 5


def test_ntp_primary_server_names_its_clock():
    _, (d,) = dissect_all([datagram(1, ntp(0x24, stratum=1, refid=b"GPS\x00"),
                                    "10.0.0.1", 123, "10.0.0.5", 123)])
    assert d.value("ntp.refid") == "GPS"


# --- SSDP -------------------------------------------------------------------------------------


def test_ssdp_search_and_notify():
    search = (b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n"
              b"MX: 2\r\nST: ssdp:all\r\n\r\n")
    notify = (b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nNT: upnp:rootdevice\r\n"
              b"NTS: ssdp:alive\r\nLOCATION: http://192.168.1.1:5000/rootDesc.xml\r\n"
              b"SERVER: Linux UPnP/1.0 MiniUPnPd/2.3\r\n\r\n")
    _, (a, b) = dissect_all([
        datagram(1, search, "192.168.1.10", 50000, "239.255.255.250", 1900),
        datagram(2, notify, "192.168.1.1", 1900, "239.255.255.250", 1900),
    ])
    assert (a.columns.protocol, a.columns.info) == ("SSDP", "M-SEARCH * HTTP/1.1")
    assert a.protocols == "frame:eth:ip:udp:ssdp"
    assert a.value("http.request.method") == "M-SEARCH"
    assert a.value("http.host") == "239.255.255.250:1900"
    assert compile_filter("ssdp").matches(a)
    assert b.columns.info == "NOTIFY * HTTP/1.1"
    assert b.value("http.location") == "http://192.168.1.1:5000/rootDesc.xml"
    assert b.value("http.server") == "Linux UPnP/1.0 MiniUPnPd/2.3"


# --- NBNS -------------------------------------------------------------------------------------


def nb_name(name: str, suffix: int) -> bytes:
    raw = name.ljust(15)[:15].encode() + bytes([suffix])
    return b"\x20" + bytes(c for b in raw for c in (0x41 + (b >> 4), 0x41 + (b & 0x0F))) + b"\x00"


def nbns(ident, flags, questions=(), answers=(), additional=()):
    header = struct.pack(">HHHHHH", ident, flags, len(questions), len(answers), 0,
                         len(additional))
    return header + b"".join(questions) + b"".join(answers) + b"".join(additional)


def question(name, suffix, rtype=0x20):
    return nb_name(name, suffix) + struct.pack(">HH", rtype, 1)


def nb_record(name_bytes, address, flags=0x0000, ttl=300000):
    return name_bytes + struct.pack(">HHIH", 0x20, 1, ttl, 6) + struct.pack(">H", flags) \
        + bytes(int(x) for x in address.split("."))


def test_decode_name():
    assert decode_name(nb_name("WPAD", 0x00)[1:33]) == ("WPAD", 0x00)
    assert decode_name(b"bad")[1] == -1


def test_nbns_query_registration_and_answer():
    query = nbns(0x1111, 0x0110, [question("WPAD", 0x00)])
    registration = nbns(0x2222, 0x2910, [question("DESKTOP-1", 0x00)],
                        additional=[nb_record(b"\xc0\x0c", "192.168.1.50")])
    answer = nbns(0x3333, 0x8500, answers=[nb_record(nb_name("FILESERVER", 0x20),
                                                     "192.168.1.60")])
    session, (q, r, a) = dissect_all([
        datagram(1, query, "192.168.1.10", 137, "192.168.1.255", 137),
        datagram(2, registration, "192.168.1.50", 137, "192.168.1.255", 137),
        datagram(3, answer, "192.168.1.60", 137, "192.168.1.10", 137),
    ])
    assert (q.columns.protocol, q.columns.info) == ("NBNS", "Name query NB WPAD<00>")
    assert q.value("nbns.flags.broadcast") is True
    assert q.value("nbns.name") == "WPAD<00>"
    assert r.columns.info == "Registration NB DESKTOP-1<00>"
    assert r.value("nbns.addr") is not None
    assert a.columns.info == "Name query response NB 192.168.1.60"
    names = session.state["names"]
    assert names["192.168.1.50"] == "DESKTOP-1"
    assert names["192.168.1.60"] == "FILESERVER"
    assert compile_filter('nbns.name contains "WPAD"').matches(q)


def test_nbns_node_status_lists_names_and_mac():
    names = (b"PC-42".ljust(15) + b"\x00" + b"\x04\x00" + b"WORKGROUP".ljust(15) + b"\x00"
             + b"\x84\x00")
    rdata = b"\x02" + names + bytes.fromhex("001122334455") + bytes(40)
    status = nbns(0x4444, 0x8400, answers=[
        nb_name("*", 0x00)
        + struct.pack(">HHIH", 0x21, 1, 0, len(rdata)) + rdata])
    _, (d,) = dissect_all([datagram(1, status, "192.168.1.42", 137, "192.168.1.10", 137)])
    assert d.values("nbns.netbios_name") == ["PC-42<00>", "WORKGROUP<00>"]
    assert str(d.value("nbns.unit_id")) == "00:11:22:33:44:55"
    assert not d.malformed
