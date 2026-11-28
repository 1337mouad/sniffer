# Plugins

Every `.py` file here (and in `%APPDATA%\sniffer\plugins`) is loaded when sniffer starts.
Saving a file while the window is open reloads it. Tools > Plugins lists what loaded, what
each one adds, and any errors with their line numbers. Files starting with `_` are skipped,
so rename a plugin to `_name.py` to switch it off.

The examples:

| File | Shows how to |
|---|---|
| `wireguard.py` | Decode a protocol: fields, a port, a heuristic, a column |
| `more_alerts.py` | Write alert rules: in Python (with a threshold) or as a display filter |
| `tls_clients.py` | Combine an observer, a panel and a column |
| `markdown_export.py` | Add an export format |

Everything comes from one import:

```python
from sniffer.api import *
```

| Function | Adds |
|---|---|
| `protocol(abbrev, name, short)`, `field(abbrev, name, type)` | A protocol and its filterable fields |
| `@dissector(PROTO, pdu_length=...)` | A dissector (with `pdu_length`, TCP reassembly too) |
| `register_port("udp.port", 9999, "myproto")` | Send a port's packets to it |
| `register_heuristic("udp", "myproto", check)` | Try it on packets that `check(buf, pkt)` accepts |
| `add_column(title, field=... or func=...)` | A packet-list column |
| `add_color_rule(name, filter, fg, bg)` | A coloring rule, before your own rules |
| `add_alert(name, filter=... or func=...)` | An alert rule |
| `add_observer(name, factory)` | Something that sees every packet once, in order |
| `add_panel(title, factory)` | A dockable panel (View > Panels) |
| `add_exporter(name, ".ext", func)` | An export format (File > Export Packet Dissections) |

A plugin is Python code that runs with your permissions: only add files you trust.
