"""TLS: records, handshake messages, certificates, JA3/JA4, and what's encrypted."""

import hashlib

import pytest

from sniffer.core.engine import Session
from sniffer.dissectors.tls import Hello, ja3, ja4, record_length
from sniffer.dissectors.tls_constants import HELLO_RETRY_RANDOM
from sniffer.filter import compile_filter

from conversation import Conversation
from tls_messages import (
    EXPECTED_JA4,
    certificate,
    client_hello,
    handshake,
    record,
    self_signed,
    server_hello,
    u16,
)

SERVER = ("93.184.216.34", 443)


def run(conversation):
    session = Session()
    return session, [session.dissect(f) for f in conversation.frames]


def tls13_conversation():
    c = Conversation(server=SERVER)
    hello = c.send(record(22, client_hello(), version=0x0301))
    server = c.send(record(22, server_hello()) + record(20, b"\x01")
                    + record(23, b"\xaa" * 40) + record(23, b"\xbb" * 30), from_client=False)
    client = c.send(record(20, b"\x01") + record(23, b"\xcc" * 50))
    data = c.send(record(23, b"\xdd" * 100), from_client=False)
    return c, hello[0], server[0], client[0], data[0]


# --- record boundaries --------------------------------------------------------------------


@pytest.mark.parametrize(("data", "expected"), [
    (b"\x16\x03\x01\x00\x05hello", 10),
    (b"\x16\x03\x01", None),  # need the length
    (b"\x16", None),
    (b"GET / HTTP/1.1", 0),
    (b"\x17\x02\x00\x00\x01", 0),  # not version 3.x
    (b"\x17\x03\x03\xff\xff", 0),  # longer than any record can be
])
def test_record_length(data, expected):
    assert record_length(data) == expected


# --- the Client Hello and fingerprints ----------------------------------------------------------


def test_client_hello_ja4_matches_the_reference_example():
    _, frames = run(tls13_conversation()[0])
    d = frames[3]
    assert d.value("tls.handshake.ja4") == EXPECTED_JA4
    assert d.value("tls.handshake.ja4_r") == (
        "t13d1516h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,"
        "cca9_0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01_"
        "0403,0804,0401,0503,0805,0501,0806,0601")


def test_client_hello_fields_and_info():
    _, frames = run(tls13_conversation()[0])
    d = frames[3]
    assert d.columns.protocol == "TLSv1.3"
    assert d.columns.info == "Client Hello (SNI=example.com)"
    assert d.protocols == "frame:eth:ip:tcp:tls"
    assert d.value("tls.handshake.type") == 1
    assert d.value("tls.handshake.extensions_server_name") == "example.com"
    assert d.values("tls.handshake.extensions_alpn_str") == ["h2", "http/1.1"]
    assert d.values("tls.handshake.extensions.supported_version") == [0x7A7A, 0x0304, 0x0303]
    assert d.values("tls.handshake.ciphersuite")[:2] == [0x1A1A, 0x1301]
    assert d.find("tls.record").text == "TLSv1.3 Record Layer: Handshake Protocol: Client Hello"
    texts = [n.text for n in d.walk()]
    assert "Cipher Suite: TLS_AES_128_GCM_SHA256 (0x1301)" in texts
    assert "Cipher Suite: Reserved (GREASE) (0x1a1a)" in texts
    assert "Extension: server_name (len=16) name=example.com" in texts
    assert compile_filter('tls.handshake.extensions_server_name == "example.com"').matches(d)
    assert compile_filter("tls.handshake.type == 1").matches(d)


def test_ja3_leaves_grease_out():
    _, frames = run(tls13_conversation()[0])
    d = frames[3]
    full = d.value("tls.handshake.ja3_full")
    assert full == ("771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-"
                    "47-53,27-0-51-16-17513-23-45-13-5-35-18-43-65281-11-10-21,29-23-24,0")
    assert d.value("tls.handshake.ja3") == hashlib.md5(full.encode()).hexdigest()


def test_ja4_edge_cases():
    no_sni = Hello(version=0x0303, ciphers=[0x1301], extensions=[0x000D], sig_algs=[0x0403])
    assert ja4(no_sni)[0].startswith("t12i010100_")
    weird_alpn = Hello(version=0x0303, alpn=["\x00x"])
    assert ja4(weird_alpn)[0][8:10] == "08"  # first and last hex digit of "0078"
    empty = Hello(version=0x0301)
    assert ja4(empty, "q")[0] == "q10i000000_000000000000_000000000000"
    assert ja3(empty)[0] == "769,,,,"


def test_sni_teaches_the_server_name():
    session, _ = run(tls13_conversation()[0])
    assert session.state["names"][SERVER[0]] == "example.com"


# --- the server side, TLS 1.3 ---------------------------------------------------------------


def test_tls13_server_flight():
    c, _, server, client, data = tls13_conversation()
    _, frames = run(c)
    d = frames[server - 1]
    assert d.columns.protocol == "TLSv1.3"
    assert d.columns.info == ("Server Hello, Change Cipher Spec, Application Data, "
                              "Application Data")
    assert len(d.find_all("tls")) == 1  # all four records under one TLS item
    assert len(d.find_all("tls.record")) == 4
    assert d.value("tls.handshake.extensions.supported_version") == 0x0304
    assert d.value("tls.handshake.ja3s_full") == "771,4865,43-51"
    labels = [n.text for n in d.find_all("tls.record")]
    assert labels[0] == "TLSv1.3 Record Layer: Handshake Protocol: Server Hello"
    assert labels[1] == "TLSv1.3 Record Layer: Change Cipher Spec Protocol: Change Cipher Spec"
    # TLS 1.3 sends the server's ALPN choice encrypted: the application protocol is unknown
    assert labels[2] == "TLSv1.3 Record Layer: Application Data Protocol: Application Data"
    assert frames[client - 1].columns.info == "Change Cipher Spec, Application Data"
    assert frames[data - 1].value("tls.app_data_proto") is None


def test_tls12_alpn_names_the_application_protocol():
    from tls_messages import alpn

    c = Conversation(server=SERVER)
    c.send(record(22, client_hello()))
    c.send(record(22, server_hello(0xC02F, tls13=False, extensions=alpn("h2"))),
           from_client=False)
    [data] = c.send(record(23, b"\x01" * 20), from_client=False)
    d = run(c)[1][data - 1]
    assert d.find("tls.record").text == "TLSv1.2 Record Layer: Application Data Protocol: h2"
    assert d.value("tls.app_data_proto") == "h2"


def test_hello_retry_request():
    c = Conversation(server=SERVER)
    c.send(record(22, client_hello()))
    [number] = c.send(record(22, server_hello(random=HELLO_RETRY_RANDOM)), from_client=False)
    d = run(c)[1][number - 1]
    assert d.columns.info == "Hello Retry Request"


# --- TLS 1.2: certificates, key exchange, encrypted handshake ------------------------------------


def tls12_server_flight(der: bytes) -> bytes:
    key_exchange = handshake(12, b"\x03" + u16(0x001D) + b"\x20" + bytes(32) + u16(0x0804)
                             + u16(4) + b"sign")
    return (server_hello(0xC02F, tls13=False) + certificate(der) + key_exchange
            + handshake(14))


def test_tls12_handshake_with_certificate():
    der = self_signed("example.com")
    c = Conversation(server=SERVER)
    c.send(record(22, client_hello(), version=0x0301))
    [server] = c.send(record(22, tls12_server_flight(der)), from_client=False, size=None)
    [finish] = c.send(record(22, handshake(16, b"\x20" + bytes(32))) + record(20, b"\x01")
                      + record(22, b"\x99" * 40))
    [server_end] = c.send(record(20, b"\x01") + record(22, b"\x88" * 40), from_client=False)
    [alert] = c.send(record(21, b"\x77" * 26))
    _, frames = run(c)

    d = frames[server - 1]
    assert d.columns.protocol == "TLSv1.2"
    assert d.columns.info == "Server Hello, Certificate, Server Key Exchange, Server Hello Done"
    assert d.find("tls.record").text == ("TLSv1.2 Record Layer: Handshake Protocol: "
                                         "Multiple Handshake Messages")
    assert d.value("x509af.subject") == "CN=example.com"
    assert d.value("x509af.serialNumber") == "1234abcd"
    assert d.values("x509ce.dNSName") == ["example.com", "www.example.com"]
    assert d.value("tls.handshake.server_named_curve") == 0x001D
    assert any(e.label == "Self-signed certificate" for e in d.experts)
    assert compile_filter('x509ce.dNSName == "www.example.com"').matches(d)

    assert frames[finish - 1].columns.info == ("Client Key Exchange, Change Cipher Spec, "
                                               "Encrypted Handshake Message")
    assert frames[server_end - 1].columns.info == ("Change Cipher Spec, "
                                                   "Encrypted Handshake Message")
    assert frames[alert - 1].columns.info == "Encrypted Alert"


def test_expired_certificate_is_flagged():
    der = self_signed(days=5)
    c = Conversation(server=SERVER)
    [number] = c.send(record(22, certificate(der)), from_client=False)
    d = run(c)[1][number - 1]
    assert any(e.label.startswith("Certificate expired on") for e in d.experts)


def test_handshake_message_split_across_records():
    der = self_signed("split.example")
    flight = server_hello(0xC02F, tls13=False) + certificate(der) + handshake(14)
    cut = len(flight) // 2
    c = Conversation(server=SERVER)
    c.send(record(22, client_hello()))
    [first] = c.send(record(22, flight[:cut]), from_client=False)
    [second] = c.send(record(22, flight[cut:]), from_client=False)
    session, frames = run(c)
    assert frames[first - 1].columns.info == "Server Hello"
    d = frames[second - 1]
    assert d.columns.info == "Certificate, Server Hello Done"
    assert d.value("x509af.subject") == "CN=split.example"
    assert [s.name for s in d.sources] == [f"Reassembled Handshake Message "
                                           f"({len(certificate(der))} bytes)"]
    again = session.dissect_at(c.frames[second - 1], relative_ns=0, delta_ns=0)
    assert again.value("x509af.subject") == "CN=split.example"


def test_alert_in_the_clear():
    c = Conversation(server=SERVER)
    [number] = c.send(record(21, b"\x02\x28"), from_client=False)
    d = run(c)[1][number - 1]
    assert d.columns.info == "Alert (Level: Fatal, Description: Handshake Failure)"
    assert d.value("tls.alert_message.desc") == 40


# --- over TCP -----------------------------------------------------------------------------------


def test_record_split_over_segments_is_reassembled():
    c = Conversation(server=SERVER)
    numbers = c.send(record(22, client_hello()), size=100)
    _, frames = run(c)
    assert frames[numbers[0] - 1].columns.info.endswith("[TCP segment of a reassembled PDU]")
    last = frames[numbers[-1] - 1]
    assert last.columns.info == "Client Hello (SNI=example.com)"
    assert last.value("tls.handshake.ja4") == EXPECTED_JA4


def test_tls_found_by_heuristic_on_another_port():
    c = Conversation(server=("10.0.0.2", 9443))
    [number] = c.send(record(22, client_hello()))
    assert run(c)[1][number - 1].columns.info == "Client Hello (SNI=example.com)"


def test_not_tls_on_port_443():
    c = Conversation(server=SERVER)
    [number] = c.send(b"SSH-2.0-OpenSSH_9.6\r\n")
    d = run(c)[1][number - 1]
    assert (d.columns.protocol, d.columns.info) == ("TLS", "Ignored Unknown Record")
