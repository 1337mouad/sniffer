"""SSDP (UPnP device discovery): HTTP messages sent over UDP multicast to port 1900.

"M-SEARCH" asks who's there, "NOTIFY" announces a device, and an "HTTP/1.1 200 OK"
answers a search. The headers are HTTP's, so they're found under the http.* fields.
"""

from __future__ import annotations

from sniffer.core.fields import protocol
from sniffer.core.registry import REGISTRY
from sniffer.dissectors.http import dissect_message

PROTO = protocol("ssdp", "Simple Service Discovery Protocol", "SSDP")


@REGISTRY.dissector(PROTO)
def dissect_ssdp(buf, pkt, tree):
    return dissect_message(buf, pkt, tree, PROTO, track=False)


REGISTRY.register("udp.port", 1900, "ssdp")
