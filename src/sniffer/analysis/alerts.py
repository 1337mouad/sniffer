"""Alerts: rules that watch every packet, in capture order, and raise what they notice.

A rule is either a display filter ("tcp.port == 23") or a Python function that keeps its
own state (counting ports for a scan, remembering which MAC an IP had). Rules come from
the built-in features and from plugins (``sniffer.api.add_alert``). Which rules are on, and
their thresholds, are saved in ``%APPDATA%\\sniffer\\alerts.json``.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from sniffer.extensions import EXTENSIONS, AlertRule
from sniffer.filter import FilterError, compile_filter
from sniffer.paths import profile_dir

CONFIG_FILE = "alerts.json"
SEVERITY_ORDER = {"info": 0, "warning": 1, "critical": 2}
MAX_ALERTS = 100_000  # a runaway rule can't fill memory


@dataclass(frozen=True, slots=True)
class Alert:
    number: int  # frame number
    time_ns: int
    rule: str
    severity: str
    message: str


class AlertEngine:
    """An observer: give it every packet in order (``packet``); alerts pile up in
    ``alerts`` and are passed to ``listener`` as they happen."""

    def __init__(self, rules: list[AlertRule] | None = None,
                 listener: Callable[[Alert], None] | None = None):
        rules = configured_rules() if rules is None else rules
        self.rules = [r for r in rules if r.enabled]
        self.listener = listener
        self.alerts: list[Alert] = []
        self.errors: dict[str, str] = {}  # rule name -> why it was switched off
        self.dropped = 0
        self._filters = {}
        for rule in self.rules:
            if rule.filter is not None:
                try:
                    self._filters[rule.name] = compile_filter(rule.filter)
                except FilterError as exc:
                    self.errors[rule.name] = exc.message
        self._states = {rule.name: {"settings": dict(rule.settings)} for rule in self.rules}
        self._last: dict[tuple, int] = {}  # (rule, key) -> time of its last alert

    def packet(self, index: int, dissection) -> None:
        for rule in self.rules:
            if rule.name in self.errors:
                continue
            try:
                found = self._check(rule, dissection)
            except Exception as exc:  # a broken rule is switched off, not fatal
                self.errors[rule.name] = f"{type(exc).__name__}: {exc}"
                continue
            for message, key in found:
                self._raise(rule, dissection, message, key)

    def _check(self, rule: AlertRule, d) -> list[tuple[str, object]]:
        if rule.filter is not None:
            if not self._filters[rule.name].matches(d):
                return []
            message = rule.message(d) if callable(rule.message) else (rule.message or rule.name)
            return [(message, rule.key(d) if rule.key else message)]
        result = rule.func(d, self._states[rule.name])
        if result is None:
            return []
        items = result if isinstance(result, list) else [result]
        found = []
        for item in items:
            if isinstance(item, tuple):
                found.append((str(item[0]), item[1]))
            elif item:
                found.append((str(item), str(item)))
        return found

    def _raise(self, rule: AlertRule, d, message: str, key) -> None:
        now = d.frame.timestamp_ns
        last = self._last.get((rule.name, key))
        if last is not None and now - last < rule.cooldown * 1e9:
            return
        self._last[(rule.name, key)] = now
        if len(self.alerts) >= MAX_ALERTS:
            self.dropped += 1
            return
        alert = Alert(d.frame.number, now, rule.name, rule.severity, message)
        self.alerts.append(alert)
        if self.listener is not None:
            self.listener(alert)

    def state(self, rule_name: str) -> dict:
        """What a Python rule keeps (e.g. the domains "New domain" has seen)."""
        return self._states.get(rule_name, {})

    def counts(self) -> dict[str, int]:
        result = {"info": 0, "warning": 0, "critical": 0}
        for alert in self.alerts:
            result[alert.severity] += 1
        return result


# --- which rules are on (saved) ------------------------------------------------------------------


def config_path() -> Path:
    return profile_dir() / CONFIG_FILE


def load_config(path: Path | None = None) -> dict:
    try:
        data = json.loads((path or config_path()).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def save_config(rules: list[AlertRule], path: Path | None = None) -> None:
    path = path or config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {r.name: {"enabled": r.enabled, "settings": r.settings} for r in rules}
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def configured_rules(path: Path | None = None) -> list[AlertRule]:
    """Every registered rule (copied), with your saved on/off choices and thresholds."""
    config = load_config(path)
    rules = []
    for rule in EXTENSIONS.alerts:
        rule = copy.copy(rule)
        rule.settings = dict(rule.settings)
        saved = config.get(rule.name)
        if isinstance(saved, dict):
            rule.enabled = bool(saved.get("enabled", rule.enabled))
            for name, value in (saved.get("settings") or {}).items():
                if name in rule.settings and isinstance(value, int | float):
                    rule.settings[name] = value
        rules.append(rule)
    return rules
