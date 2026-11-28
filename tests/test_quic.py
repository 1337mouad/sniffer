"""QUIC: headers, coalesced packets, Initial decryption (RFC 9001 test vectors), CRYPTO
frames put back in order, and the TLS Client Hello inside (JA4 with "q")."""

import pytest

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

from sniffer.core.engine import Session  # noqa: E402
from sniffer.core.frame import Frame  # noqa: E402
from sniffer.dissectors.quic import (  # noqa: E402
    V2,
    decode_packet_number,
    initial_keys,
)

from packets import TS, ethernet, ipv4, udp  # noqa: E402
from tls_messages import EXPECTED_JA4, client_hello  # noqa: E402

RFC_DCID = bytes.fromhex("8394c8f03e515708")
# RFC 9001 appendix A.3: the server's Initial packet (ACK + CRYPTO with a Server Hello)
RFC_SERVER_INITIAL = bytes.fromhex(
    "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a"
    "5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3"
    "dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84"
    "022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4"
    "2158407dd074ee")
CLIENT, SERVER = ("10.0.0.1", 51000), ("142.250.1.1", 443)
CLIENT_SCID = bytes.fromhex("c0ffee00")


def varint(value: int) -> bytes:
    if value < 0x40:
        return bytes([value])
    if value < 0x4000:
        return (0x4000 | value).to_bytes(2)
    return (0x80000000 | value).to_bytes(4)


def crypto_frame(offset: int, data: bytes) -> bytes:
    return b"\x06" + varint(offset) + varint(len(data)) + data


def initial_packet(dcid: bytes, scid: bytes, frames: bytes, *, pn: int = 0, client=True,
                   key_dcid: bytes = RFC_DCID, version: int = 1, pad_to: int = 1162) -> bytes:
    """Encrypt an Initial packet the way RFC 9001 §5 says (independently of the dissector's
    own decryption code, except for the key derivation, checked against the RFC below)."""
    payload = frames + bytes(max(pad_to - len(frames), 0))
    pn_bytes = pn.to_bytes(2)
    packet_type = 0x01 if version == V2 else 0x00
    header = (bytes([0xC0 | packet_type << 4 | (len(pn_bytes) - 1)]) + version.to_bytes(4)
              + bytes([len(dcid)]) + dcid + bytes([len(scid)]) + scid + varint(0)
              + varint(len(pn_bytes) + len(payload) + 16) + pn_bytes)
    keys = initial_keys(key_dcid, version, client=client)
    nonce = bytes(a ^ b for a, b in zip(keys.iv, pn.to_bytes(12), strict=True))
    sealed = AESGCM(keys.key).encrypt(nonce, payload, header)
    sample = sealed[4 - len(pn_bytes) : 20 - len(pn_bytes)]
    encryptor = Cipher(algorithms.AES(keys.hp), modes.ECB()).encryptor()
    mask = encryptor.update(sample) + encryptor.finalize()
    protected = bytearray(header)
    protected[0] ^= mask[0] & 0x0F
    for i in range(len(pn_bytes)):
        protected[len(header) - len(pn_bytes) + i] ^= mask[1 + i]
    return bytes(protected) + sealed


def datagram(number: int, payload: bytes, *, from_client=True, sport=None, dport=None):
    (src, s), (dst, d) = (CLIENT, SERVER) if from_client else (SERVER, CLIENT)
    data = ethernet(ipv4(udp(sport or s, dport or d, payload), 17, src=src, dst=dst), 0x0800)
    return Frame(number, TS + number * 1_000_000, data, len(data), 1)


def dissect_all(frames):
    session = Session()
    return session, [session.dissect(f) for f in frames]


# --- the RFC 9001 test vectors -----------------------------------------------------------------


def test_initial_keys_match_rfc_9001():
    client = initial_keys(RFC_DCID, 1, client=True)
    assert client.key.hex() == "1f369613dd76d5467730efcbe3b1a22d"
    assert client.iv.hex() == "fa044b2f42a3fd3b46fb255c"
    assert client.hp.hex() == "9f50449e04a0e810283a1e9933adedd2"
    server = initial_keys(RFC_DCID, 1, client=False)
    assert server.key.hex() == "cf3a5331653c364c88f0f379b6067e37"
    assert server.iv.hex() == "0ac1493ca1905853b0bba03e"
    assert server.hp.hex() == "c206b8d9b9f0f37644430b490eeaa314"


def test_header_protection_mask_matches_rfc_9001():
    hp = initial_keys(RFC_DCID, 1, client=True).hp
    encryptor = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
    mask = encryptor.update(bytes.fromhex("d1b1c98dd7689fb8ec11d242b123dc9b"))
    assert mask[:5].hex() == "437b9aec36"


@pytest.mark.parametrize(("largest", "truncated", "bits", "expected"), [
    (0xA82F30EA, 0x9B32, 16, 0xA82F9B32),  # RFC 9000 appendix A.3's example
    (-1, 0, 16, 0),
    (5, 6, 8, 6),
    (250, 2, 8, 258),  # wrapped past 255
])
def test_packet_number_decoding(largest, truncated, bits, expected):
    assert decode_packet_number(largest, truncated, bits) == expected


def test_rfc_server_initial_is_decrypted():
    client = initial_packet(RFC_DCID, b"", crypto_frame(0, client_hello()))
    _, (first, second) = dissect_all([datagram(1, client),
                                      datagram(2, RFC_SERVER_INITIAL, from_client=False)])
    assert first.columns.protocol == "QUIC"
    d = second
    assert d.columns.info == "Initial, SCID=f067a5502a4262b5, PKN: 1, ACK, CRYPTO, Server Hello"
    assert d.value("quic.packet_number") == 1
    assert d.value("tls.handshake.type") == 2
    assert d.value("tls.handshake.ciphersuite") == 0x1301
    assert d.value("tls.handshake.extensions.supported_version") == 0x0304
    assert d.protocols == "frame:eth:ip:udp:quic:tls"
    assert [s.name for s in d.sources] == ["Decrypted QUIC (99 bytes)",
                                           "Reassembled CRYPTO data (90 bytes)"]
    assert not d.malformed


# --- the Client Hello, split and shuffled like Chrome does ------------------------------------


def chrome_style():
    hello = client_hello("www.google.com")
    a, b, c = hello[:100], hello[100:200], hello[200:]
    one = initial_packet(RFC_DCID, CLIENT_SCID,
                         b"\x01" + crypto_frame(100, b) + b"\x00" * 5 + crypto_frame(0, a))
    two = initial_packet(RFC_DCID, CLIENT_SCID, crypto_frame(200, c), pn=1)
    return [datagram(1, one), datagram(2, two)]


def test_client_hello_from_shuffled_crypto_frames():
    session, (first, second) = dissect_all(chrome_style())
    assert first.columns.info == ("Initial, DCID=8394c8f03e515708, SCID=c0ffee00, PKN: 0, PING, "
                                  "CRYPTO, PADDING")
    assert first.find("tls") is None
    assert second.columns.info.endswith("PKN: 1, CRYPTO, PADDING, Client Hello "
                                        "(SNI=www.google.com)")
    assert second.value("tls.handshake.extensions_server_name") == "www.google.com"
    assert second.value("tls.handshake.ja4") == "q" + EXPECTED_JA4[1:]
    assert second.values("quic.crypto.offset") == [200]
    assert session.state["names"][SERVER[0]] == "www.google.com"


def test_revisiting_shows_the_same_client_hello():
    frames = chrome_style()
    session, _ = dissect_all(frames)
    again = session.dissect_at(frames[1], relative_ns=0, delta_ns=0)
    assert again.value("tls.handshake.ja4") == "q" + EXPECTED_JA4[1:]
    first_again = session.dissect_at(frames[0], relative_ns=0, delta_ns=0)
    assert first_again.value("quic.packet_number") == 0


# --- other packets -----------------------------------------------------------------------------


def test_short_header_uses_the_connection_ids_learned():
    client = initial_packet(RFC_DCID, CLIENT_SCID, crypto_frame(0, client_hello()))
    short = bytes([0x40 | 0x01]) + bytes.fromhex("f067a5502a4262b5") + bytes(40)
    _, frames = dissect_all([datagram(1, client),
                             datagram(2, RFC_SERVER_INITIAL, from_client=False),
                             datagram(3, short)])
    d = frames[2]
    assert d.columns.info == "Protected Payload (KP0), DCID=f067a5502a4262b5"
    assert d.value("quic.dcid") == bytes.fromhex("f067a5502a4262b5")
    assert d.value("quic.connection.number") == 0


def test_coalesced_initial_and_handshake():
    client = initial_packet(RFC_DCID, CLIENT_SCID, crypto_frame(0, client_hello()))
    handshake = (bytes([0xE0]) + (1).to_bytes(4) + b"\x04" + CLIENT_SCID + b"\x00" + varint(30)
                 + bytes(30))
    _, frames = dissect_all([datagram(1, client),
                             datagram(2, RFC_SERVER_INITIAL + handshake, from_client=False)])
    info = frames[1].columns.info
    assert info.startswith("Initial, SCID=f067a5502a4262b5, PKN: 1")
    assert info.endswith("; Handshake, DCID=c0ffee00")
    assert len(frames[1].find_all("quic")) == 2


def test_server_initial_without_the_client_one_is_not_decrypted():
    _, (d,) = dissect_all([datagram(1, RFC_SERVER_INITIAL, from_client=False)])
    assert d.columns.info == "Initial, SCID=f067a5502a4262b5"
    assert any("decryption failed" in e.label for e in d.experts)
    assert not d.malformed


def test_version_negotiation():
    packet = (bytes([0x80]) + bytes(4) + b"\x04" + CLIENT_SCID + b"\x08" + RFC_DCID
              + (1).to_bytes(4) + V2.to_bytes(4))
    _, (d,) = dissect_all([datagram(1, packet, from_client=False)])
    assert d.columns.info == "Version Negotiation"
    assert d.values("quic.supported_version") == [1, V2]


def test_quic_v2_initial():
    packet = initial_packet(RFC_DCID, CLIENT_SCID, crypto_frame(0, client_hello()), version=V2)
    _, (d,) = dissect_all([datagram(1, packet)])
    assert d.columns.info.startswith("Initial, DCID=8394c8f03e515708")
    assert d.value("tls.handshake.extensions_server_name") == "example.com"


def test_found_by_heuristic_on_another_port():
    packet = initial_packet(RFC_DCID, CLIENT_SCID, crypto_frame(0, client_hello()))
    _, (d,) = dissect_all([datagram(1, packet, dport=4433)])
    assert d.columns.protocol == "QUIC"
    assert d.value("tls.handshake.ja4").startswith("q13d")
