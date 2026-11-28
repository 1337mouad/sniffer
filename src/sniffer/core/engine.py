"""Running dissectors over frames.

    session = Session()                 # one per capture: keeps capture-wide state
    for frame in frames:
        d = session.dissect(frame)
        d.columns.info, d.value("ip.src"), d.tree

A broken or hostile packet never raises out of here: problems become expert-info
nodes in the tree ("[Malformed Packet: DNS]"), like in Wireshark.
"""

from __future__ import annotations

import contextlib
from collections.abc import Hashable, Iterator
from dataclasses import dataclass
from dataclasses import field as dc_field
from typing import Any

from sniffer.core.buffer import Buffer, DissectionError, OutOfBounds
from sniffer.core.frame import Frame
from sniffer.core.registry import REGISTRY, Dissector, Registry
from sniffer.core.tree import Node, Severity

MAX_DEPTH = 32  # protocol layers per packet; stops tunnels-in-tunnels loops


class Columns:
    """The packet-list row. Higher layers overwrite what lower layers set."""

    __slots__ = ("source", "destination", "protocol", "info", "_frozen")

    def __init__(self) -> None:
        self.source = ""
        self.destination = ""
        self.protocol = ""
        self.info = ""
        self._frozen = 0

    def set(
        self,
        *,
        source: str | None = None,
        destination: str | None = None,
        protocol: str | None = None,
        info: str | None = None,
    ) -> None:
        if self._frozen:
            return
        if source is not None:
            self.source = source
        if destination is not None:
            self.destination = destination
        if protocol is not None:
            self.protocol = protocol
        if info is not None:
            self.info = info

    def append_info(self, text: str, separator: str = " ") -> None:
        if not self._frozen:
            self.info = f"{self.info}{separator}{text}" if self.info else text

    @contextlib.contextmanager
    def frozen(self) -> Iterator[None]:
        """Ignore column changes, e.g. while dissecting the packet quoted inside an ICMP error."""
        self._frozen += 1
        try:
            yield
        finally:
            self._frozen -= 1

    def __repr__(self) -> str:
        return (
            f"Columns(source={self.source!r}, destination={self.destination!r}, "
            f"protocol={self.protocol!r}, info={self.info!r})"
        )


class Packet:
    """What dissectors share while one frame is dissected (Wireshark's ``pinfo``)."""

    def __init__(
        self,
        frame: Frame,
        registry: Registry,
        state: dict[str, Any],
        *,
        relative_ns: int | None = None,
        delta_ns: int | None = None,
    ):
        self.frame = frame
        self.registry = registry
        self.state = state  # capture-wide, per protocol (TCP streams etc.)
        self.relative_ns = relative_ns
        self.delta_ns = delta_ns
        self.columns = Columns()
        self.layers: list[str] = []
        self.data: dict[str, Any] = {}  # notes from lower to upper layers, e.g. "ip.ttl"
        self.net_src: object = None
        self.net_dst: object = None
        self.src_port: int | None = None
        self.dst_port: int | None = None
        self.in_error_packet = False  # inside the copy of a packet quoted by an ICMP error
        self.sources: list[Buffer] = []  # bytes besides the frame's own (reassembled data)
        self._depth = 0

    def add_source(self, data: bytes, name: str) -> Buffer:
        """Bytes that aren't in the frame itself, e.g. a message put back together from
        several TCP segments. Fields read from the returned buffer point into it, and the
        bytes pane shows it as an extra tab."""
        buf = Buffer(data, name=name)
        self.sources.append(buf)
        return buf

    # --- handing off to the next layer -----------------------------------------------

    def lookup(self, table: str, key: Hashable) -> Dissector | None:
        return self.registry.lookup(table, key)

    def call(self, table: str, key: Hashable, buf: Buffer, tree: Node) -> int | None:
        """Dissect ``buf`` with whatever ``table`` maps ``key`` to, or as plain data."""
        return self.run(self.lookup(table, key) or self._data, buf, tree)

    def call_by_name(self, name: str, buf: Buffer, tree: Node) -> int | None:
        return self.run(self.registry.get(name) or self._data, buf, tree)

    def call_ports(
        self, table: str, ports: tuple[int, int], buf: Buffer, tree: Node, *, heuristics: str
    ) -> int | None:
        """Try the lower port first (servers usually have it), then heuristics, then data."""
        return self.run(self.choose(table, ports, buf, heuristics=heuristics), buf, tree)

    def choose(self, table: str, ports: tuple[int, int], buf: Buffer, *,
               heuristics: str) -> Dissector:
        """Which dissector ``call_ports`` would run."""
        for port in sorted(set(ports)):
            dissector = self.lookup(table, port)
            if dissector is not None:
                return dissector
        for check, name in self.registry.heuristics.get(heuristics, []):
            dissector = self.registry.get(name)
            if dissector is not None and _safe_check(check, buf, self):
                return dissector
        return self._data

    @property
    def _data(self) -> Dissector:
        return self.registry.dissectors["data"]

    def run(self, dissector: Dissector, buf: Buffer, tree: Node) -> int | None:
        """Run one dissector, turning any failure into an expert node in ``tree``."""
        if self._depth >= MAX_DEPTH:
            tree.add_expert(Severity.ERROR, "Too many protocol layers; dissection stopped")
            return None
        self.layers.append(dissector.protocol or dissector.name)
        self._depth += 1
        try:
            return dissector.func(buf, self, tree)
        except OutOfBounds as exc:
            self._report_out_of_bounds(dissector, exc, tree)
        except DissectionError as exc:
            self._report_malformed(dissector, tree, str(exc))
        except Exception as exc:  # a dissector bug must never take the app down
            problem = f"{type(exc).__name__}: {exc}"
            tree.add_expert(Severity.ERROR, f"Dissector bug in {dissector.short_name}: {problem}")
        finally:
            self._depth -= 1
        return None

    def _report_out_of_bounds(self, dissector: Dissector, exc: OutOfBounds, tree: Node) -> None:
        name = dissector.short_name
        if self.in_error_packet:
            text = f"Quoted {name} packet is incomplete (normal in ICMP errors)"
            tree.add_expert(Severity.NOTE, text)
        elif exc.captured:
            text = f"Packet size limited during capture: {name} truncated"
            tree.add_expert(Severity.WARNING, text)
        else:
            self._report_malformed(dissector, tree, "")

    def _report_malformed(self, dissector: Dissector, tree: Node, detail: str) -> None:
        text = f"Malformed Packet: {dissector.short_name}"
        tree.add_expert(Severity.ERROR, f"{text}: {detail}" if detail else text)
        self.columns.set(protocol=dissector.short_name)
        self.columns.append_info("[Malformed Packet]")

    @contextlib.contextmanager
    def error_packet(self) -> Iterator[None]:
        """Dissect a quoted packet (ICMP error payload) without touching the columns."""
        previous = self.in_error_packet
        self.in_error_packet = True
        with self.columns.frozen():
            try:
                yield
            finally:
                self.in_error_packet = previous


@dataclass
class Dissection:
    """The result of dissecting one frame."""

    frame: Frame
    tree: Node  # root; its children are the layers: Frame, Ethernet II, IPv4, ...
    columns: Columns
    layers: list[str]
    relative_ns: int | None = None  # time since the first frame of the capture
    sources: list[Buffer] = dc_field(default_factory=list)  # extra byte sources (reassembled)
    _index: dict | None = dc_field(default=None, init=False, repr=False, compare=False)

    @property
    def protocols(self) -> str:
        return ":".join(self.layers)

    def walk(self) -> Iterator[Node]:
        return self.tree.walk()

    def field_index(self) -> dict[str, list[Node]]:
        """Every field node grouped by field name, in tree order (built once, then cached).
        This is what display filters search."""
        if self._index is None:
            index: dict[str, list[Node]] = {}
            for node in self.tree.walk():
                if node.field is not None:
                    index.setdefault(node.field.abbrev, []).append(node)
            self._index = index
        return self._index

    def find(self, abbrev: str) -> Node | None:
        nodes = self.field_index().get(abbrev)
        return nodes[0] if nodes else None

    def find_all(self, abbrev: str) -> list[Node]:
        return list(self.field_index().get(abbrev, ()))

    def value(self, abbrev: str, default: object = None) -> object:
        node = self.find(abbrev)
        return node.value if node is not None else default

    def values(self, abbrev: str) -> list[object]:
        return [n.value for n in self.find_all(abbrev)]

    @property
    def experts(self) -> list[Node]:
        return [n for n in self.walk() if n.severity is not None]

    @property
    def malformed(self) -> bool:
        return any(n.severity >= Severity.ERROR for n in self.experts)


class Session:
    """Dissects the frames of one capture in order, keeping capture-wide state."""

    def __init__(self, registry: Registry | None = None):
        load_builtin_dissectors()
        self.registry = registry or REGISTRY
        self.state: dict[str, Any] = {}
        self._first_ns: int | None = None
        self._previous_ns: int | None = None

    def dissect(self, frame: Frame) -> Dissection:
        """Dissect the next frame of the capture, in order."""
        if self._first_ns is None:
            self._first_ns = frame.timestamp_ns
        previous = self._previous_ns if self._previous_ns is not None else frame.timestamp_ns
        self._previous_ns = frame.timestamp_ns
        return _dissect(
            frame, self.registry, self.state,
            relative_ns=frame.timestamp_ns - self._first_ns,
            delta_ns=frame.timestamp_ns - previous,
        )

    def dissect_at(self, frame: Frame, *, relative_ns: int, delta_ns: int) -> Dissection:
        """Dissect any frame again, out of order (e.g. the one clicked in the GUI).
        The caller knows its times; the session's running order isn't changed."""
        return _dissect(frame, self.registry, self.state, relative_ns=relative_ns,
                        delta_ns=delta_ns)


def dissect(frame: Frame, registry: Registry | None = None) -> Dissection:
    """Dissect a single frame with no capture context (no relative times, no streams)."""
    load_builtin_dissectors()
    return _dissect(frame, registry or REGISTRY, {}, relative_ns=None, delta_ns=None)


def _dissect(
    frame: Frame,
    registry: Registry,
    state: dict[str, Any],
    *,
    relative_ns: int | None,
    delta_ns: int | None,
) -> Dissection:
    buf = Buffer(frame.data, 0, max(frame.original_length, len(frame.data)))
    pkt = Packet(frame, registry, state, relative_ns=relative_ns, delta_ns=delta_ns)
    root = Node()
    pkt.run(registry.dissectors["frame"], buf, root)
    protocols = pkt.data.get("frame.protocols")
    if isinstance(protocols, Node):
        protocols.value = ":".join(pkt.layers)
    return Dissection(frame, root, pkt.columns, pkt.layers, relative_ns, pkt.sources)


def _safe_check(check, buf: Buffer, pkt: Packet) -> bool:
    try:
        return bool(check(buf, pkt))
    except Exception:
        return False


def load_builtin_dissectors() -> None:
    import sniffer.dissectors  # noqa: F401 - importing registers them
