"""A scripted TCP conversation that exercises every analysis flag, for several test files.

Client 10.0.0.1:50000 talks to server 10.0.0.2:80 (client ISN 1000, server ISN 5000).
"""

from __future__ import annotations

import struct

from sniffer.core.frame import Frame

from packets import TS, ethernet, ipv4, tcp

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10
CLIENT, SERVER = ("10.0.0.1", 50000), ("10.0.0.2", 80)
MS = 1_000_000
REQUEST = b"GET / HTTP/1.1\r\n\r\n"  # 18 bytes
A, B, C, D = b"A" * 100, b"B" * 100, b"C" * 100, b"D" * 50
SYN_OPTIONS_CLIENT = struct.pack(">BBH", 2, 4, 1460) + b"\x01" + bytes([3, 3, 8])  # WS 8
SYN_OPTIONS_SERVER = struct.pack(">BBH", 2, 4, 1460) + b"\x01" + bytes([3, 3, 7])  # WS 7

# (number, from client?, flags, seq, ack, window, payload, options)
STEPS = [
    (1, True, SYN, 1000, 0, 64240, b"", SYN_OPTIONS_CLIENT),
    (2, False, SYN | ACK, 5000, 1001, 65535, b"", SYN_OPTIONS_SERVER),
    (3, True, ACK, 1001, 5001, 502, b"", b""),
    (4, True, PSH | ACK, 1001, 5001, 502, REQUEST, b""),
    (5, False, ACK, 5001, 1019, 512, b"", b""),  # ACKs frame 4
    (6, False, PSH | ACK, 5001, 1019, 512, A, b""),
    (7, False, PSH | ACK, 5101, 1019, 512, B, b""),
    (8, True, ACK, 1019, 5101, 502, b"", b""),  # ACKs frame 6, not 7 (B "lost")
    (9, True, ACK, 1019, 5101, 502, b"", b""),  # Dup ACK 8#1
    (10, True, ACK, 1019, 5101, 502, b"", b""),  # Dup ACK 8#2
    (11, False, PSH | ACK, 5101, 1019, 512, B, b""),  # fast retransmission of B
    (12, False, PSH | ACK, 5001, 1019, 512, A, b""),  # A again, already ACKed: spurious
    (13, True, ACK, 1019, 5201, 0, b"", b""),  # zero window
    (14, False, ACK, 5301, 1019, 512, D, b""),  # skips 5201..5301: previous segment lost
    (15, False, ACK, 5201, 1019, 512, C, b""),  # the gap arrives late: out-of-order
    (16, True, ACK, 1018, 5351, 502, b"", b""),  # keep-alive (seq = next - 1)
    (17, True, RST | ACK, 1019, 5351, 0, b"", b""),
    (18, True, SYN, 9000, 0, 64240, b"", SYN_OPTIONS_CLIENT),  # same ports, new connection
]


def frames() -> list[Frame]:
    result = []
    for number, from_client, flags, seq, ack, window, payload, options in STEPS:
        (src, sport), (dst, dport) = (CLIENT, SERVER) if from_client else (SERVER, CLIENT)
        segment = tcp(sport, dport, flags, payload, options, seq=seq, ack=ack, window=window)
        data = ethernet(ipv4(segment, 6, src=src, dst=dst), 0x0800)
        result.append(Frame(number, TS + number * MS, data, len(data), 1))
    return result
