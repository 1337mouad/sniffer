"""The Python console: scripting against the open capture (``sniffer shell FILE``, or
View > Panels > Python Console in the window)."""

from __future__ import annotations

from collections.abc import Iterator

from sniffer.filter import compile_filter

BANNER = """sniffer Python console. Ready-made names:
  store                the open capture (len(store) packets)
  dissect(n)           packet number n (1-based): .tree, .columns, .value("ip.src"), ...
  packets("dns")       every packet matching a display filter (all without one)
  count("tls")         how many packets match
  values("dns.qry.name", "dns")   every value of a field (optionally in matching packets)
  devices(), domains(), alerts()  what the analysis found
  selected()           the packet selected in the window (window only)
  apply_filter("http"), go_to(n)  drive the window (window only)"""


def namespace(store, window=None) -> dict:
    def dissect(number: int):
        return store.dissect(number - 1)

    def packets(display_filter: str | None = None) -> Iterator:
        test = compile_filter(display_filter) if display_filter else None
        for index in range(len(store)):
            d = store.dissect(index)
            if test is None or test.matches(d):
                yield d

    def count(display_filter: str | None = None) -> int:
        return sum(1 for _ in packets(display_filter))

    def values(field: str, display_filter: str | None = None) -> list:
        return [v for d in packets(display_filter) for v in d.values(field)]

    def _observer(name: str):
        store.analyze()
        return store.observers.get(name)

    def devices():
        observer = _observer("devices")
        return observer.rows() if observer else []

    def domains(by_domain: bool = False):
        observer = _observer("domains")
        return observer.rows(by_domain=by_domain) if observer else []

    def alerts():
        observer = _observer("alerts")
        return list(observer.alerts) if observer else []

    names = {"store": store, "dissect": dissect, "packets": packets, "count": count,
             "values": values, "devices": devices, "domains": domains, "alerts": alerts,
             "compile_filter": compile_filter}
    if window is not None:
        names.update(window=window, selected=window.selected_dissection,
                     apply_filter=window._apply_filter_text, go_to=window.go_to_packet)
    return names
