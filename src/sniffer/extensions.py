"""What plugins (and the built-in features) add besides dissectors and fields.

Columns, coloring rules, alert rules, panels, exporters and observers are kept here,
each tagged with its *owner*: "builtin" or a plugin's name. Unloading a plugin removes
everything it owns; listeners (the window, an open capture) are told so they can
rebuild what depends on it.
"""

from __future__ import annotations

import contextlib
import inspect
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

BUILTIN = "builtin"
SEVERITIES = ("info", "warning", "critical")


def _arity(func: Callable) -> int:
    """How many positional arguments ``func`` takes (to call it with or without context)."""
    try:
        parameters = inspect.signature(func).parameters.values()
    except (TypeError, ValueError):
        return 1
    if any(p.kind is p.VAR_POSITIONAL for p in parameters):
        return 99
    return sum(p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD) for p in parameters)


@dataclass(eq=False)
class ColumnSpec:
    """A packet-list column. ``func(dissection)`` or ``func(dissection, store)`` gives
    its text; a field column shows that field's values."""

    title: str
    func: Callable
    field: str | None = None  # set for "show this field" columns
    width: int | None = None
    align: str = "left"  # left, right or center
    visible: bool = True  # shown by default
    description: str = ""
    owner: str = BUILTIN
    takes_store: bool = False

    def __post_init__(self) -> None:
        self.takes_store = _arity(self.func) >= 2

    def text(self, dissection, store=None) -> str:
        try:
            value = self.func(dissection, store) if self.takes_store else self.func(dissection)
        except Exception as exc:  # a column must never break the packet list
            return f"[error: {type(exc).__name__}]"
        return "" if value is None else str(value)


@dataclass(eq=False)
class ColorRuleSpec:
    name: str
    filter: str
    foreground: str
    background: str
    owner: str = BUILTIN


@dataclass(eq=False)
class AlertRule:
    """Raise an alert when a packet matches ``filter``, or when ``func`` says so.

    ``func(dissection, state)`` returns None, a message, a (message, key) pair, or a list
    of those; ``state`` is a dict the rule keeps for the whole capture. The same rule and
    key don't alert again within ``cooldown`` seconds (``key`` defaults to the message).
    """

    name: str
    filter: str | None = None
    func: Callable | None = None
    message: str | Callable | None = None  # for filter rules: text, or func(dissection)
    severity: str = "warning"
    key: Callable | None = None  # for filter rules: func(dissection) -> dedup key
    cooldown: float = 60.0
    description: str = ""
    enabled: bool = True
    owner: str = BUILTIN
    settings: dict = field(default_factory=dict)  # tunable numbers (thresholds), saved

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"severity must be one of {', '.join(SEVERITIES)}")
        if (self.filter is None) == (self.func is None):
            raise ValueError("an alert rule needs either a filter or a func (not both)")


@dataclass(eq=False)
class PanelSpec:
    """A dockable panel in the window: ``factory(context) -> QWidget``."""

    title: str
    factory: Callable
    area: str = "bottom"  # bottom, right or left
    visible: bool = False  # shown when first opened
    owner: str = BUILTIN


@dataclass(eq=False)
class ExporterSpec:
    """Save packets in another format: ``func(dissections, out, context)`` writes to the
    open file ``out`` (text unless ``binary``)."""

    name: str
    extension: str  # ".json"
    func: Callable
    description: str = ""
    binary: bool = False
    owner: str = BUILTIN


@dataclass(eq=False)
class ObserverSpec:
    """Something that sees every packet once, in capture order (``factory()`` makes one
    per capture; it has ``packet(index, dissection)``)."""

    name: str
    factory: Callable
    owner: str = BUILTIN


KINDS = ("columns", "color_rules", "alerts", "panels", "exporters", "observers")


class Extensions:
    def __init__(self) -> None:
        self.columns: list[ColumnSpec] = []
        self.color_rules: list[ColorRuleSpec] = []
        self.alerts: list[AlertRule] = []
        self.panels: list[PanelSpec] = []
        self.exporters: list[ExporterSpec] = []
        self.observers: list[ObserverSpec] = []
        self.owner = BUILTIN  # who's registering right now (set while a plugin loads)
        self._listeners: list[Callable[[], None]] = []

    def add(self, kind: str, item):
        item.owner = self.owner
        items = getattr(self, kind)
        if kind in ("observers", "exporters"):  # the same name replaces
            items[:] = [i for i in items if i.name != item.name]
        items.append(item)
        return item

    def remove_owner(self, owner: str) -> int:
        removed = 0
        for kind in KINDS:
            items = getattr(self, kind)
            kept = [i for i in items if i.owner != owner]
            removed += len(items) - len(kept)
            items[:] = kept
        return removed

    def owned_by(self, owner: str) -> dict[str, list]:
        return {kind: [i for i in getattr(self, kind) if i.owner == owner] for kind in KINDS}

    @contextlib.contextmanager
    def owned(self, owner: str) -> Iterator[None]:
        previous, self.owner = self.owner, owner
        try:
            yield
        finally:
            self.owner = previous

    # --- change notifications -------------------------------------------------------------

    def subscribe(self, listener: Callable[[], None]) -> None:
        self._listeners.append(listener)

    def unsubscribe(self, listener: Callable[[], None]) -> None:
        with contextlib.suppress(ValueError):
            self._listeners.remove(listener)

    def notify(self) -> None:
        for listener in list(self._listeners):
            listener()


EXTENSIONS = Extensions()
