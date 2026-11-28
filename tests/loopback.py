"""Helpers for live tests: find Npcap's loopback adapter and send UDP traffic over it."""

from __future__ import annotations

import socket
import threading

import pytest

from sniffer.capture import interfaces, npcap

needs_npcap = [
    pytest.mark.npcap,
    pytest.mark.skipif(not npcap.is_available(), reason="Npcap/libpcap not installed"),
]


def loopback_interface() -> interfaces.Interface:
    for iface in interfaces.list_interfaces():
        if iface.is_loopback:
            return iface
    pytest.skip("no loopback capture adapter (install Npcap with 'Support loopback traffic')")


class UdpTraffic:
    """Send a datagram to 127.0.0.1:<port> every 20 ms while the context is open."""

    PAYLOAD = b"sniffer-loopback-test"

    def __init__(self) -> None:
        self._receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._receiver.bind(("127.0.0.1", 0))
        self.port = self._receiver.getsockname()[1]
        self._done = threading.Event()
        self._thread = threading.Thread(target=self._send, daemon=True)

    def _send(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            while not self._done.wait(0.02):
                sender.sendto(self.PAYLOAD, ("127.0.0.1", self.port))

    def __enter__(self) -> UdpTraffic:
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._done.set()
        self._thread.join()
        self._receiver.close()
