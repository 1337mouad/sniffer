"""Hostile input for the application protocols and TCP reassembly: cut, corrupt, drop,
duplicate and reorder; nothing may raise out of a dissector ("Dissector bug")."""

import gzip
import random
import struct

import pytest

from sniffer.core.engine import Session, dissect
from sniffer.core.frame import Frame

from conversation import Conversation
from packets import TS, ethernet, frame, ipv4, udp
from tls_messages import certificate, client_hello, handshake, record, server_hello
from tls_messages import u16 as pack16

SERVER = ("93.184.216.34", 443)


def eth_udp(sport, dport, payload):
    return ethernet(ipv4(udp(sport, dport, payload), 17), 0x0800)


def http_flow() -> Conversation:
    body = gzip.compress(b"<html>hello</html>\n" * 20)
    chunked = f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n\r\n"
    c = Conversation()
    c.send(b"GET /a HTTP/1.1\r\nHost: x\r\nCookie: a=1; b\r\n"
           b"Authorization: Basic Zm9vOmJhcg==\r\n\r\n")
    c.send(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n"
           b"Content-Type: text/html\r\n\r\n" + chunked, from_client=False, size=90)
    return c


def tls_flow() -> Conversation:
    from tls_messages import self_signed

    c = Conversation(server=SERVER)
    c.send(record(22, client_hello()), size=150)
    key_exchange = handshake(12, b"\x03" + pack16(0x001D) + b"\x20" + bytes(32) + pack16(0x0804)
                             + pack16(4) + b"sign")
    flight = (server_hello(0xC02F, tls13=False) + certificate(self_signed()) + key_exchange
              + handshake(14))
    c.send(record(22, flight[:300]) + record(22, flight[300:]), from_client=False, size=200)
    c.send(record(20, b"\x01") + record(22, b"\x99" * 40))
    c.send(record(23, b"\x55" * 500), from_client=False, size=120)
    return c


FLOWS = {"http": http_flow, "tls": tls_flow}


def bugs(dissection):
    return [e.label for e in dissection.experts if "Dissector bug" in e.label]


# --- single packets ------------------------------------------------------------------------------


def single_samples():
    def ntp_packet():
        return struct.pack(">BBbb", 0x24, 2, 3, -20) + bytes(8) + b"\x01\x02\x03\x04" \
            + struct.pack(">QQQQ", 1, 2, 3, 4)

    nb_name = b"\x20" + b"FHEPFCELEHFCEPFF" + b"CACACACACACACAAA" + b"\x00"
    nbns = (struct.pack(">HHHHHH", 1, 0x8500, 0, 1, 0, 0) + nb_name
            + struct.pack(">HHIH", 0x20, 1, 300, 6) + b"\x00\x00" + bytes([10, 0, 0, 7]))
    ssdp = b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nNTS: ssdp:alive\r\n\r\n"
    samples = {
        "ntp": eth_udp(123, 123, ntp_packet()),
        "nbns": eth_udp(137, 137, nbns),
        "ssdp": eth_udp(1900, 1900, ssdp),
    }
    for name, flow in FLOWS.items():
        for i, f in enumerate(flow().frames):
            if len(f.data) > 54:  # carries a payload
                samples[f"{name}-{i}"] = f.data
    # whole messages in one segment, so every parser sees the corruption directly
    from tls_messages import self_signed

    whole = Conversation(server=SERVER, handshake=False)
    whole.send(record(22, client_hello()))
    whole.send(record(22, server_hello(0xC02F, tls13=False) + certificate(self_signed())
                      + handshake(14)), from_client=False)
    web = Conversation(handshake=False)
    web.send(http_flow().frames[4].data[54:] + http_flow().frames[5].data[54:])
    body = gzip.compress(b"line\n" * 30)
    web.send(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n"
             b"Content-Type: text/plain\r\n\r\n" + f"{len(body):x}\r\n".encode() + body
             + b"\r\n0\r\n\r\n", from_client=False)
    for i, f in enumerate(whole.frames + web.frames):
        samples[f"whole-{i}"] = f.data
    return samples


SINGLE = single_samples()


@pytest.mark.parametrize("name", SINGLE)
def test_every_truncation(name):
    data = SINGLE[name]
    for cut in range(0, len(data) + 1, max(1, len(data) // 150)):
        assert not bugs(dissect(frame(data[:cut]))), f"{name} cut to {cut} bytes"
        snapped = dissect(frame(data[:cut], original_length=len(data)))
        assert not bugs(snapped), f"{name} snapped at {cut} bytes"


@pytest.mark.parametrize("name", SINGLE)
def test_random_corruption(name):
    data = SINGLE[name]
    rng = random.Random(f"apps-{name}")
    for _ in range(150):
        mutated = bytearray(data)
        for _ in range(rng.randint(1, 8)):
            mutated[rng.randrange(54, len(mutated)) if len(mutated) > 54 else
                    rng.randrange(len(mutated))] = rng.randrange(256)
        assert not bugs(dissect(frame(bytes(mutated)))), f"{name}: {mutated.hex()}"


# --- QUIC: corrupt the plaintext, then encrypt it, so the frame and TLS parsers see it --------


def test_quic_corrupted_plaintext():
    pytest.importorskip("cryptography")
    from test_quic import RFC_DCID, crypto_frame, datagram, initial_packet

    hello = client_hello()
    plain = b"\x01" + crypto_frame(0, hello[:200]) + crypto_frame(200, hello[200:])
    rng = random.Random("quic-plaintext")
    for _ in range(150):
        mutated = bytearray(plain)
        for _ in range(rng.randint(1, 6)):
            mutated[rng.randrange(len(mutated))] = rng.randrange(256)
        packet = initial_packet(RFC_DCID, b"\x01\x02", bytes(mutated))
        session = Session()
        d = session.dissect(datagram(1, packet))
        assert not bugs(d), mutated.hex()


# --- TCP conversations: drop, duplicate, reorder, overlap, corrupt ---------------------------


def scramble(frames, rng):
    out = []
    for f in frames:
        roll = rng.random()
        if roll < 0.08:
            continue  # lost
        out.append(f)
        if roll > 0.92:
            out.append(f)  # retransmitted
    for _ in range(rng.randint(0, 4)):  # reordered
        i, j = rng.randrange(len(out)), rng.randrange(len(out))
        out[i], out[j] = out[j], out[i]
    numbered = []
    for number, f in enumerate(out, 1):
        data = bytearray(f.data)
        if rng.random() < 0.15 and len(data) > 60:
            data[rng.randrange(54, len(data))] = rng.randrange(256)
        numbered.append(Frame(number, TS + number * 1000, bytes(data), len(data), 1))
    return numbered


@pytest.mark.parametrize("name", FLOWS)
def test_scrambled_conversations(name):
    base = FLOWS[name]().frames
    rng = random.Random(f"scramble-{name}")
    for _ in range(60):
        frames = scramble(base, rng)
        session = Session()
        state_reader = {f.number: f.data for f in frames}
        session.state["frame_reader"] = state_reader.__getitem__
        for f in frames:
            assert not bugs(session.dissect(f)), f"first pass, frame {f.number}"
        for f in reversed(frames):  # every frame again, out of order
            again = session.dissect_at(f, relative_ns=0, delta_ns=0)
            assert not bugs(again), f"revisit, frame {f.number}"


def test_overlapping_segments_with_different_sizes():
    """Retransmissions that re-cut the data at other boundaries."""
    c = Conversation(server=SERVER)
    payload = record(22, client_hello())
    c.send(payload[:100])
    seq = c.next_seq[True]
    c.raw(payload[50:260], from_client=True, seq=seq - 50)  # overlaps the first segment
    c.raw(payload[260:], from_client=True, seq=seq + 160)
    session = Session()
    frames = [session.dissect(f) for f in c.frames]
    assert not any(bugs(d) for d in frames)
    assert frames[-1].columns.info == "Client Hello (SNI=example.com)"


# --- observers and alert rules on hostile input ------------------------------------------------


def test_observers_and_alert_rules_survive_garbage():
    from sniffer.cli_features import SessionHost
    from sniffer.features.alert_rules import CLEARTEXT_PORTS

    rng = random.Random("observers")
    samples = list(SINGLE.values())
    for port in CLEARTEXT_PORTS:  # payloads on the ports the credential rule reads
        c = Conversation(server=("10.0.0.2", port), handshake=False)
        c.send(b"PASS x\r\nAUTH PLAIN\r\na LOGIN b c\r\n")
        samples.append(c.frames[0].data)
    for name, flow in FLOWS.items():
        session = Session()
        host = SessionHost(session, alerts=True)
        frames = scramble(flow().frames, rng) + [
            Frame(1000 + i, TS + i, bytes(m), len(m), 1)
            for i, m in enumerate(_mutations(samples, rng, 300))]
        for index, f in enumerate(frames):
            host.see(index, session.dissect(f))
        engine = host.observers["alerts"]
        assert host.observer_errors == {}, name
        assert engine.errors == {}, name
        for observer in ("devices", "domains"):
            host.observers[observer].rows()


def _mutations(samples, rng, count):
    for _ in range(count):
        mutated = bytearray(rng.choice(samples))
        for _ in range(rng.randint(1, 8)):
            mutated[rng.randrange(14, len(mutated))] = rng.randrange(256)
        yield mutated
