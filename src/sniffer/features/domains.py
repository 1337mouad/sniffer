"""Domain view: traffic grouped by the name it went to instead of by IP address.

Every TCP/UDP conversation gets a name: the server name it asked for (TLS/QUIC SNI or the
HTTP Host), else what DNS answers in the capture called its remote address, else just the
address. Conversations are then added up per name, and per registrable domain
("www.google.com" and "mail.google.com" both count for "google.com").
"""

from __future__ import annotations

from dataclasses import dataclass, field

from sniffer.api import add_observer
from sniffer.features.common import addresses, base_domain, conversation, is_address, is_local


@dataclass
class _Conversation:
    remote: object  # the server's address (the side the first packet went to)
    first_ns: int
    last_ns: int = 0
    packets: int = 0
    bytes: int = 0
    name: str = ""  # from SNI or HTTP Host
    protocols: set = field(default_factory=set)
    first_index: int = 0


@dataclass
class DomainRow:
    name: str  # host name, or the address when no name is known
    domain: str  # registrable domain ("google.com"), or the address
    packets: int = 0
    bytes: int = 0
    connections: int = 0
    first_ns: int = 0
    last_ns: int = 0
    addresses: set = field(default_factory=set)
    protocols: set = field(default_factory=set)
    processes: set = field(default_factory=set)
    named: bool = True  # False: no name known, it's an address


class DomainStats:
    def __init__(self, store=None):
        self.store = store
        self.conversations: dict[tuple, _Conversation] = {}

    def packet(self, index: int, d) -> None:
        key = conversation(d)
        if key is None:
            return
        source, destination = addresses(d)
        if source is None:
            return
        now = d.frame.timestamp_ns
        conv = self.conversations.get(key)
        if conv is None:
            # the first packet usually goes client -> server; if it came from a local
            # address to... a local one, keep that guess too
            remote = destination if not (is_local(destination) and not is_local(source)) \
                else source
            conv = self.conversations[key] = _Conversation(remote, now, first_index=index)
        conv.last_ns = now
        conv.packets += 1
        conv.bytes += d.frame.original_length
        top = d.layers[-1] if d.layers else ""
        if top not in ("data", "tcp", "udp"):
            conv.protocols.add(top)
        if not conv.name:
            sni = d.value("tls.handshake.extensions_server_name")
            host = d.value("http.host")
            if sni:
                name = sni.lower()
            elif host and d.value("http.request"):
                name = (host.rsplit(":", 1)[0] if host.count(":") == 1 else host).lower()
            else:
                return
            if not is_address(name):  # "Host: 192.168.1.1" names nothing
                conv.name = name

    def rows(self, *, by_domain: bool = False) -> list[DomainRow]:
        """One row per host name (or per registrable domain), biggest first."""
        names = self.store.names if self.store is not None else {}
        processes = getattr(self.store, "observers", {}).get("processes") if self.store else None
        rows: dict[str, DomainRow] = {}
        for key, conv in self.conversations.items():
            name = conv.name or names.get(str(conv.remote), "")
            named = bool(name)
            if not named:
                name = str(conv.remote)
            domain = base_domain(name) if named else name
            label = domain if by_domain else name
            row = rows.get(label)
            if row is None:
                row = rows[label] = DomainRow(label, domain, first_ns=conv.first_ns,
                                              named=named)
            row.packets += conv.packets
            row.bytes += conv.bytes
            row.connections += 1
            row.first_ns = min(row.first_ns, conv.first_ns)
            row.last_ns = max(row.last_ns, conv.last_ns)
            row.addresses.add(conv.remote)
            row.protocols |= conv.protocols
            if processes is not None:
                process = processes.process_of(key)
                if process:
                    row.processes.add(process.name)
        return sorted(rows.values(), key=lambda r: r.bytes, reverse=True)


def domain_filter(row: DomainRow) -> str:
    """A display filter for a row's traffic: its addresses."""
    v4 = sorted(str(a) for a in row.addresses if getattr(a, "version", 4) == 4)
    v6 = sorted(str(a) for a in row.addresses if getattr(a, "version", 4) == 6)
    parts = []
    if v4:
        parts.append(f"ip.addr == {v4[0]}" if len(v4) == 1 else f"ip.addr in {{{' '.join(v4)}}}")
    if v6:
        parts.append(f"ipv6.addr == {v6[0]}" if len(v6) == 1
                     else f"ipv6.addr in {{{' '.join(v6)}}}")
    return " || ".join(parts)


add_observer("domains", DomainStats)
