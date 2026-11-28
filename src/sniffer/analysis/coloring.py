"""Coloring rules: a display filter plus colors; the first matching rule colors the packet.

The rules live in ``coloring_rules.json`` in your config folder (created with
Wireshark-like defaults the first time) and can be edited there or in the GUI
(View > Coloring Rules). A rule whose filter doesn't compile is skipped, not fatal.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path

from sniffer.core.engine import Dissection
from sniffer.filter import FilterError, compile_filter
from sniffer.paths import profile_dir

RULES_FILE = "coloring_rules.json"
DARK_TEXT = "#12272e"


@dataclass
class ColoringRule:
    name: str
    filter: str
    foreground: str = DARK_TEXT
    background: str = "#ffffff"
    enabled: bool = True


DEFAULT_RULES = [
    ColoringRule("Bad TCP", "tcp.analysis.flags && !tcp.analysis.window_update "
                 "&& !tcp.analysis.keep_alive", "#ff5f5f", "#000000"),
    ColoringRule("ICMP errors", "icmp.type in {3 4 5 11 12} || icmpv6.type in {1..4}",
                 "#b7f774", "#12272e"),
    ColoringRule("TCP RST", "tcp.flags.reset == 1", "#fffc9c", "#a40000"),
    ColoringRule("TTL low", "ip.ttl < 5 && !(ip.dst == 224.0.0.0/4)", "#fffc9c", "#a40000"),
    ColoringRule("ARP", "arp", DARK_TEXT, "#fafff0"),
    ColoringRule("ICMP", "icmp || icmpv6", DARK_TEXT, "#fce0ff"),
    ColoringRule("TCP SYN/FIN", "tcp.flags & 0x03", DARK_TEXT, "#a0a0a0"),
    ColoringRule("HTTP", "http || tcp.port == 80", DARK_TEXT, "#e4ffc7"),
    ColoringRule("DNS", "dns || mdns || llmnr", DARK_TEXT, "#d6f5f5"),
    ColoringRule("TCP", "tcp", DARK_TEXT, "#e7e6ff"),
    ColoringRule("UDP", "udp", DARK_TEXT, "#daeeff"),
    ColoringRule("Broadcast", "eth.dst == ff:ff:ff:ff:ff:ff", "#babdb6", "#ffffff"),
]


class Colorizer:
    """Callable: dissection -> index of the first matching enabled rule, or -1."""

    def __init__(self, rules: list[ColoringRule]):
        self.rules = rules
        self.errors: dict[int, str] = {}  # rule index -> why its filter was skipped
        self._compiled = []
        for i, rule in enumerate(rules):
            if not rule.enabled:
                continue
            try:
                self._compiled.append((i, compile_filter(rule.filter)))
            except FilterError as exc:
                self.errors[i] = exc.message

    def __call__(self, dissection: Dissection) -> int:
        for index, display_filter in self._compiled:
            if display_filter.matches(dissection):
                return index
        return -1


def rules_path() -> Path:
    return profile_dir() / RULES_FILE


def default_rules() -> list[ColoringRule]:
    return [ColoringRule(**asdict(rule)) for rule in DEFAULT_RULES]


def load_rules(path: Path | None = None) -> list[ColoringRule]:
    """Your rules, or the defaults when there's no rules file (or it can't be read)."""
    path = path or rules_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return [ColoringRule(**{k: v for k, v in item.items() if k in ColoringRule.__annotations__})
                for item in data["rules"]]
    except (OSError, ValueError, KeyError, TypeError):
        return default_rules()


def save_rules(rules: list[ColoringRule], path: Path | None = None) -> Path:
    path = path or rules_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {"version": 1, "rules": [asdict(rule) for rule in rules]}
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path
