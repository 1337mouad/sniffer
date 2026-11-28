"""Build TLS handshake messages and records for tests.

``client_hello()`` reproduces the example in FoxIO's JA4 documentation, whose JA4 is
t13d1516h2_8daaf6152771_e5627efa2ab1, with GREASE values added (they must be ignored).
"""

from __future__ import annotations

import struct

CIPHERS = [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC013,
           0xC014, 0x009C, 0x009D, 0x002F, 0x0035]
SIG_ALGS = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]
EXPECTED_JA4 = "t13d1516h2_8daaf6152771_e5627efa2ab1"


def u16(value: int) -> bytes:
    return struct.pack(">H", value)


def u24(value: int) -> bytes:
    return value.to_bytes(3, "big")


def extension(kind: int, data: bytes = b"") -> bytes:
    return u16(kind) + u16(len(data)) + data


def server_name(name: str) -> bytes:
    encoded = name.encode()
    entry = b"\x00" + u16(len(encoded)) + encoded
    return extension(0x0000, u16(len(entry)) + entry)


def alpn(*protocols: str) -> bytes:
    body = b"".join(bytes([len(p)]) + p.encode() for p in protocols)
    return extension(0x0010, u16(len(body)) + body)


def client_extensions(sni: str = "example.com") -> list[bytes]:
    """The extensions of the JA4 example, in its order, plus a GREASE one first."""
    algorithms = b"".join(u16(a) for a in SIG_ALGS)
    groups = u16(0x2A2A) + u16(0x001D) + u16(0x0017) + u16(0x0018)
    share = u16(0x001D) + u16(32) + bytes(32)
    return [
        extension(0x0A0A),  # GREASE
        extension(0x001B, b"\x02\x00\x02"),  # compress_certificate: brotli
        server_name(sni),
        extension(0x0033, u16(len(share)) + share),  # key_share
        alpn("h2", "http/1.1"),
        extension(0x4469, u16(3) + b"\x02h2"),  # application_settings
        extension(0x0017),  # extended_master_secret
        extension(0x002D, b"\x01\x01"),  # psk_key_exchange_modes
        extension(0x000D, u16(len(algorithms)) + algorithms),  # signature_algorithms
        extension(0x0005, b"\x01\x00\x00\x00\x00"),  # status_request
        extension(0x0023),  # session_ticket
        extension(0x0012),  # signed_certificate_timestamp
        extension(0x002B, b"\x06" + u16(0x7A7A) + u16(0x0304) + u16(0x0303)),  # versions
        extension(0xFF01, b"\x00"),  # renegotiation_info
        extension(0x000B, b"\x01\x00"),  # ec_point_formats
        extension(0x000A, u16(len(groups)) + groups),  # supported_groups
        extension(0x0015, bytes(10)),  # padding
    ]


def client_hello(sni: str = "example.com", extensions: list[bytes] | None = None) -> bytes:
    """A Client Hello handshake message (not yet in a record)."""
    ciphers = u16(0x1A1A) + b"".join(u16(c) for c in CIPHERS)  # GREASE first
    body = (u16(0x0303) + bytes(range(32)) + b"\x20" + bytes(32) + u16(len(ciphers)) + ciphers
            + b"\x01\x00")
    exts = b"".join(client_extensions(sni) if extensions is None else extensions)
    body += u16(len(exts)) + exts
    return b"\x01" + u24(len(body)) + body


def server_hello(cipher: int = 0x1301, *, tls13: bool = True, extensions: bytes = b"",
                 random: bytes = bytes(range(32, 64))) -> bytes:
    exts = extensions
    if tls13:
        share = u16(0x001D) + u16(32) + bytes(32)
        exts = extension(0x002B, u16(0x0304)) + extension(0x0033, share) + exts
    body = u16(0x0303) + random + b"\x20" + bytes(32) + u16(cipher) + b"\x00"
    body += u16(len(exts)) + exts
    return b"\x02" + u24(len(body)) + body


def handshake(kind: int, body: bytes = b"") -> bytes:
    return bytes([kind]) + u24(len(body)) + body


def certificate(*ders: bytes) -> bytes:
    chain = b"".join(u24(len(d)) + d for d in ders)
    return handshake(11, u24(len(chain)) + chain)


def record(content_type: int, payload: bytes, version: int = 0x0303) -> bytes:
    return bytes([content_type]) + u16(version) + u16(len(payload)) + payload


def self_signed(name: str = "example.com", *, days: int = 30) -> bytes:
    """A DER certificate for ``name`` (with subject alternative names), valid around now."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    start = datetime.datetime(2023, 11, 1, tzinfo=datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(0x1234ABCD)
            .not_valid_before(start).not_valid_after(start + datetime.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name),
                                                        x509.DNSName(f"www.{name}")]),
                           critical=False)
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(Encoding.DER)
