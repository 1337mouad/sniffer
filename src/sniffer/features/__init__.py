"""Built-in features made with the plugin API: alert rules, the device inventory, the
domain view, the bandwidth dashboard, the process column, GeoIP, exporters.

Importing this package registers them (owned by "builtin").
"""

from __future__ import annotations

_loaded = False


def attach_features(store, alert_listener=None) -> None:
    """Give a capture every registered observer (built-in and plugins'), plus the alert
    engine with your saved rule choices. Call before analyzing, to see every packet."""
    from sniffer.analysis.alerts import AlertEngine, configured_rules
    from sniffer.extensions import EXTENSIONS

    load_features()
    for name in [n for n in store.observers if n != "alerts"]:
        if name not in {spec.name for spec in EXTENSIONS.observers}:
            store.detach_observer(name)  # its plugin was unloaded
    for spec in EXTENSIONS.observers:
        store.attach_observer(spec.name, spec.factory)
    store.attach_observer("alerts", lambda: AlertEngine(configured_rules(), alert_listener))


def load_features() -> None:
    global _loaded
    if _loaded:
        return
    _loaded = True
    # processes first: the domain and bandwidth observers read what it found for a packet
    from sniffer.features import processes  # noqa: F401, I001 - importing registers it
    from sniffer.features import (  # noqa: F401 - importing registers them
        alert_rules,
        bandwidth,
        devices,
        domains,
        exporters,
        geoip,
    )
