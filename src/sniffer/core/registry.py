"""Dissector registry: which dissector handles what.

* **Dissectors** are registered by name (``"ip"``, ``"dns"``).
* **Tables** map a key found in one layer to the dissector for the next layer:
  ``ethertype`` 0x0800 → ``ip``, ``ip.proto`` 6 → ``tcp``, ``udp.port`` 53 → ``dns``.
* **Heuristics** recognize a protocol by its content when there's no key to go by.

Built-in dissectors and (later) plugins register into the same registry::

    @REGISTRY.dissector(PROTO)
    def dissect_ip(buf, pkt, tree): ...

    REGISTRY.register("ethertype", 0x0800, "ip")
"""

from __future__ import annotations

from collections.abc import Callable, Hashable
from dataclasses import dataclass
from typing import TYPE_CHECKING

from sniffer.core.buffer import Buffer
from sniffer.core.fields import Field
from sniffer.core.tree import Node

if TYPE_CHECKING:
    from sniffer.core.engine import Packet

# A dissector decodes ``buf`` into ``tree`` and returns how many bytes it used
# (None means "all of them"), so lower layers can show any trailer or padding.
DissectFunc = Callable[[Buffer, "Packet", Node], "int | None"]
# A heuristic only looks at the bytes and says whether its dissector should run.
HeuristicCheck = Callable[[Buffer, "Packet"], bool]


@dataclass(frozen=True)
class Dissector:
    name: str  # registry key, usually the protocol's filter name ("dns-tcp" for DNS over TCP)
    short_name: str  # for messages, e.g. "[Malformed Packet: IPv4]"
    func: DissectFunc
    protocol: str = ""  # the protocol's filter name, used in frame.protocols ("dns")
    # For protocols over TCP: given the bytes at the start of a message, its total length,
    # None if more bytes are needed to tell, or <= 0 if this isn't the start of a message.
    # With it, the TCP layer splits and joins segments into whole messages (reassembly).
    pdu_length: Callable[[bytes], int | None] | None = None


class DissectorTable:
    def __init__(self, name: str, description: str = ""):
        self.name = name
        self.description = description
        self._entries: dict[Hashable, str] = {}

    def add(self, key: Hashable, dissector_name: str) -> None:
        self._entries[key] = dissector_name

    def get(self, key: Hashable) -> str | None:
        return self._entries.get(key)

    def remove(self, key: Hashable) -> None:
        self._entries.pop(key, None)

    def items(self) -> list[tuple[Hashable, str]]:
        return list(self._entries.items())

    def __contains__(self, key: object) -> bool:
        return key in self._entries


class Registry:
    def __init__(self) -> None:
        self.dissectors: dict[str, Dissector] = {}
        self.tables: dict[str, DissectorTable] = {}
        self.heuristics: dict[str, list[tuple[HeuristicCheck, str]]] = {}

    def dissector(self, protocol: Field, *, name: str | None = None, pdu_length=None):
        """Decorator: register a dissector for ``protocol`` (optionally under another name).
        ``pdu_length`` turns on TCP reassembly for it (see ``Dissector.pdu_length``)."""

        def decorate(func: DissectFunc) -> DissectFunc:
            key = name or protocol.abbrev
            self.dissectors[key] = Dissector(key, protocol.short_name, func, protocol.abbrev,
                                             pdu_length)
            return func

        return decorate

    def table(self, name: str, description: str = "") -> DissectorTable:
        if name not in self.tables:
            self.tables[name] = DissectorTable(name, description)
        return self.tables[name]

    def register(self, table: str, key: Hashable, dissector_name: str) -> None:
        self.table(table).add(key, dissector_name)

    def heuristic(self, table: str, dissector_name: str, check: HeuristicCheck) -> None:
        entries = self.heuristics.setdefault(table, [])
        entries[:] = [(c, n) for c, n in entries if n != dissector_name]  # re-registering replaces
        entries.append((check, dissector_name))

    def get(self, name: str) -> Dissector | None:
        return self.dissectors.get(name)

    def lookup(self, table: str, key: Hashable) -> Dissector | None:
        entries = self.tables.get(table)
        name = entries.get(key) if entries else None
        return self.dissectors.get(name) if name else None


REGISTRY = Registry()
