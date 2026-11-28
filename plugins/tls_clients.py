"""TLS clients: which TLS/QUIC client fingerprints (JA4) appear, and which servers each
talks to. Different apps (a browser, curl, a game, malware) have different fingerprints.

An example of an observer (sees every packet once), a panel (View > Panels > TLS Clients)
and a column (View > Columns > JA4), working together.
"""

from sniffer.api import add_column, add_observer, add_panel


class Fingerprints:
    def __init__(self):
        self.clients = {}  # JA4 -> {"hellos": n, "servers": set, "quic": bool}

    def packet(self, index, d):
        ja4 = d.value("tls.handshake.ja4")
        if not ja4:
            return
        entry = self.clients.setdefault(ja4, {"hellos": 0, "servers": set(), "first": index})
        entry["hellos"] += 1
        server = d.value("tls.handshake.extensions_server_name")
        if server:
            entry["servers"].add(server)


def make_panel(context):
    from PySide6.QtWidgets import QTableWidget, QTableWidgetItem

    class Panel(QTableWidget):
        def __init__(self):
            super().__init__(0, 3)
            self.setHorizontalHeaderLabels(["JA4 fingerprint", "Client Hellos", "Servers"])
            self.horizontalHeader().setStretchLastSection(True)
            self.setColumnWidth(0, 300)
            self.verticalHeader().hide()
            self.cellDoubleClicked.connect(self.filter_row)

        def refresh(self):
            observer = context.observer("tls_clients")
            rows = sorted((observer.clients if observer else {}).items(),
                          key=lambda item: -item[1]["hellos"])
            self.setRowCount(len(rows))
            for row, (ja4, entry) in enumerate(rows):
                servers = sorted(entry["servers"])
                text = ", ".join(servers[:8]) + (f" (+{len(servers) - 8})" if len(servers) > 8
                                                 else "")
                for column, value in enumerate((ja4, str(entry["hellos"]), text)):
                    self.setItem(row, column, QTableWidgetItem(value))

        def filter_row(self, row, _column):
            context.apply_filter(f'tls.handshake.ja4 == "{self.item(row, 0).text()}"')

    return Panel()


add_observer("tls_clients", Fingerprints)
add_panel("TLS Clients", make_panel, area="right")
add_column("JA4", field="tls.handshake.ja4", visible=False, width=260)
