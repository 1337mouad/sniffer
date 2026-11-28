"""The main window: toolbar, display filter, packet list, details, bytes, status bar."""

from __future__ import annotations

import os
import platform
import tempfile

from PySide6.QtCore import QSettings, Qt, QTimer
from PySide6.QtGui import QAction, QActionGroup, QColor, QGuiApplication, QKeySequence
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QDialog,
    QFileDialog,
    QLabel,
    QMainWindow,
    QMenu,
    QMessageBox,
    QProgressBar,
    QProgressDialog,
    QSplitter,
    QStyle,
    QToolBar,
    QVBoxLayout,
    QWidget,
)

from sniffer import __version__
from sniffer.analysis.coloring import Colorizer, load_rules, save_rules
from sniffer.analysis.follow import follow, stream_of
from sniffer.analysis.stats import Statistics, io_interval_ns
from sniffer.capture import interfaces, npcap
from sniffer.capture.interfaces import Interface
from sniffer.capture.live import CaptureOptions, LiveCapture, check_capture_filter
from sniffer.capture.process import CaptureProcess, CaptureProcessError
from sniffer.core.store import PacketStore
from sniffer.core.tree import Node
from sniffer.fileio import CaptureFileError, InterfaceInfo
from sniffer.resolve import vendors
from sniffer.ui.capture_worker import CaptureWorker, ProcessCaptureWorker
from sniffer.ui.coloring_dialog import ColoringRulesDialog
from sniffer.ui.detail_tree import DetailTree
from sniffer.ui.display import DisplayUpdater
from sniffer.ui.features_host import FeatureHost
from sniffer.ui.filter_bar import DisplayFilterBar, ValidatedLineEdit
from sniffer.ui.follow_dialog import FollowDialog
from sniffer.ui.hex_view import BytesPane
from sniffer.ui.icons import app_icon
from sniffer.ui.packet_list import PacketListModel, PacketListView
from sniffer.ui.stats_dialog import StatisticsDialog
from sniffer.ui.theme import THEMES, apply_theme

CAPTURE_FILES = "Capture files (*.pcapng *.pcap *.cap *.dmp);;All files (*)"
SAVE_FORMATS = "pcapng (*.pcapng);;pcap (*.pcap)"
MAX_RECENT = 10


class MainWindow(QMainWindow):
    def __init__(self, settings: QSettings | None = None):
        super().__init__()
        self.settings = settings or QSettings("sniffer", "sniffer")
        self.store: PacketStore | None = None
        self.worker: CaptureWorker | None = None
        self.unsaved = False  # a live capture that hasn't been saved
        self.source = ""  # what's shown: a file name or the capture interface
        self.last_capture: tuple[str, str] | None = None  # (device, BPF) for Restart
        self.dropped: int | None = None
        self._interfaces: list[Interface] = []
        self._pending_select = -1
        self.rules = load_rules()
        self._colorizer: Colorizer | None = None

        self.model = PacketListModel(self)
        self.packet_list = PacketListView(self.model)
        self.details = DetailTree()
        self.bytes_pane = BytesPane()
        self.hex_view = self.bytes_pane.frame_view  # the "Frame" tab
        self.filter_bar = DisplayFilterBar()
        self.updater = DisplayUpdater(self.model, self)

        self.splitter = QSplitter(Qt.Orientation.Vertical)
        for widget in (self.packet_list, self.details, self.bytes_pane):
            self.splitter.addWidget(widget)
        self.splitter.setSizes([420, 260, 160])
        central = QWidget()
        layout = QVBoxLayout(central)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(self.filter_bar)
        layout.addWidget(self.splitter, 1)
        self.setCentralWidget(central)
        self.setAcceptDrops(True)
        self.setWindowIcon(app_icon())
        self.resize(1280, 860)

        self._build_actions()
        self._build_menus()
        self._build_toolbar()
        self._build_status_bar()
        self._connect()
        self.features = FeatureHost(self)  # plugins, extra columns, panels, alerts, ...
        self._restore_settings()
        self.refresh_interfaces()
        self._update_ui()
        self.updater.start()
        self._status_timer = QTimer(self)
        self._status_timer.timeout.connect(self._update_status)
        self._status_timer.start(300)

    # --- building ---------------------------------------------------------------------------

    def _action(self, text, slot, shortcut=None, icon=None, checkable=False) -> QAction:
        action = QAction(text, self)
        if shortcut:
            action.setShortcut(QKeySequence(shortcut))
        if icon is not None:
            action.setIcon(self.style().standardIcon(icon))
        action.setCheckable(checkable)
        action.triggered.connect(slot)
        return action

    def _build_actions(self) -> None:
        sp = QStyle.StandardPixmap
        self.open_action = self._action("&Open...", self.open_dialog, "Ctrl+O",
                                        sp.SP_DialogOpenButton)
        self.save_action = self._action("&Save As...", self.save_dialog, "Ctrl+S",
                                        sp.SP_DialogSaveButton)
        self.export_action = self._action("&Export Displayed Packets...", self.export_dialog)
        self.close_action = self._action("&Close", self.close_capture, "Ctrl+W")
        self.quit_action = self._action("&Quit", self.close, "Ctrl+Q")
        self.start_action = self._action("&Start", lambda: self.start_capture(), "Ctrl+E",
                                         sp.SP_MediaPlay)
        self.stop_action = self._action("S&top", self.stop_capture, "Ctrl+E", sp.SP_MediaStop)
        self.restart_action = self._action("&Restart", self.restart_capture, "Ctrl+R",
                                           sp.SP_BrowserReload)
        self.refresh_action = self._action("Refresh &Interfaces", self.refresh_interfaces, "F5")
        self.separate_process_action = self._action(
            "Capture in a Separate &Process", self._save_capture_mode, checkable=True)
        self.separate_process_action.setToolTip(
            "Capture with 'sniffer dumpcap' in its own process (like Wireshark's dumpcap): "
            "a busy window can't make it drop packets")
        self.autoscroll_action = self._action("&Auto Scroll in Live Capture", lambda: None,
                                              checkable=True)
        self.expand_action = self._action("&Expand All Details", self.details.expandAll,
                                          "Ctrl+Right")
        self.collapse_action = self._action("&Collapse All Details", self.details.collapseAll,
                                            "Ctrl+Left")
        self.focus_filter_action = self._action("&Display Filter", self._focus_filter, "Ctrl+/")
        self.colorize_action = self._action("Colori&ze Packet List", self.apply_coloring,
                                            checkable=True)
        self.coloring_rules_action = self._action("Coloring &Rules...", self.edit_coloring_rules)
        self.resolve_names_action = self._action(
            "Resolve &Network Addresses (from DNS in the capture)", self.update_resolution,
            checkable=True)
        self.resolve_vendors_action = self._action("Resolve &MAC Vendors",
                                                   self.update_resolution, checkable=True)
        self.follow_tcp_action = self._action("Follow &TCP Stream",
                                              lambda: self.follow_stream("tcp"),
                                              "Ctrl+Alt+Shift+T")
        self.follow_udp_action = self._action("Follow &UDP Stream",
                                              lambda: self.follow_stream("udp"),
                                              "Ctrl+Alt+Shift+U")
        self.stats_actions = {
            tab: self._action(text, lambda _=False, t=tab: self.show_statistics(t))
            for tab, text in (("hierarchy", "&Protocol Hierarchy"),
                              ("conversations", "&Conversations"), ("endpoints", "&Endpoints"),
                              ("io", "&I/O Graph"), ("experts", "E&xpert Information"))
        }
        self.theme_group = QActionGroup(self)
        self.theme_actions = {}
        for theme in THEMES:
            action = self._action(theme.capitalize(), lambda _=False, t=theme: self.set_theme(t),
                                  checkable=True)
            self.theme_group.addAction(action)
            self.theme_actions[theme] = action

    def _build_menus(self) -> None:
        bar = self.menuBar()
        file_menu = self.file_menu = bar.addMenu("&File")
        file_menu.addAction(self.open_action)
        self.recent_menu = file_menu.addMenu("Open &Recent")
        self.recent_menu.aboutToShow.connect(self._fill_recent_menu)
        file_menu.addAction(self.save_action)
        file_menu.addAction(self.export_action)
        file_menu.addAction(self.close_action)
        file_menu.addSeparator()
        file_menu.addAction(self.quit_action)
        capture_menu = self.capture_menu = bar.addMenu("&Capture")
        for action in (self.start_action, self.stop_action, self.restart_action,
                       self.refresh_action):
            capture_menu.addAction(action)
        capture_menu.addSeparator()
        capture_menu.addAction(self.separate_process_action)
        view_menu = self.view_menu = bar.addMenu("&View")
        theme_menu = view_menu.addMenu("&Theme")
        for action in self.theme_actions.values():
            theme_menu.addAction(action)
        view_menu.addAction(self.autoscroll_action)
        view_menu.addSeparator()
        view_menu.addAction(self.colorize_action)
        view_menu.addAction(self.coloring_rules_action)
        names_menu = view_menu.addMenu("Name Resol&ution")
        names_menu.addAction(self.resolve_names_action)
        names_menu.addAction(self.resolve_vendors_action)
        view_menu.addSeparator()
        view_menu.addAction(self.expand_action)
        view_menu.addAction(self.collapse_action)
        view_menu.addAction(self.focus_filter_action)
        analyze_menu = bar.addMenu("&Analyze")
        analyze_menu.addAction(self.follow_tcp_action)
        analyze_menu.addAction(self.follow_udp_action)
        analyze_menu.addSeparator()
        analyze_menu.addAction(self.stats_actions["experts"])
        statistics_menu = bar.addMenu("&Statistics")
        for tab in ("hierarchy", "conversations", "endpoints", "io"):
            statistics_menu.addAction(self.stats_actions[tab])
        help_menu = self.help_menu = bar.addMenu("&Help")
        help_menu.addAction(self._action("&About sniffer", self._about))

    def _build_toolbar(self) -> None:
        toolbar = QToolBar("Capture")
        toolbar.setObjectName("capture-toolbar")
        toolbar.setMovable(False)
        toolbar.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        for action in (self.start_action, self.stop_action, self.restart_action):
            toolbar.addAction(action)
        toolbar.addSeparator()
        toolbar.addWidget(QLabel(" Interface "))
        self.interface_box = QComboBox()
        self.interface_box.setMinimumContentsLength(28)
        self.interface_box.setSizeAdjustPolicy(
            QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        toolbar.addWidget(self.interface_box)
        toolbar.addWidget(QLabel("  Capture filter "))
        self.capture_filter = ValidatedLineEdit(self._check_capture_filter)
        self.capture_filter.setPlaceholderText("BPF, e.g. tcp port 443 or host 1.1.1.1")
        self.capture_filter.setMinimumWidth(260)
        self.capture_filter.returnPressed.connect(lambda: self.start_capture())
        toolbar.addWidget(self.capture_filter)
        toolbar.addSeparator()
        toolbar.addAction(self.open_action)
        toolbar.addAction(self.save_action)
        self.addToolBar(toolbar)

    def _build_status_bar(self) -> None:
        status = self.statusBar()
        self.progress = QProgressBar()
        self.progress.setMaximumWidth(220)
        self.progress.setTextVisible(True)
        self.progress.hide()
        self.counts_label = QLabel()
        status.addPermanentWidget(self.progress)
        status.addPermanentWidget(self.counts_label)

    def _connect(self) -> None:
        self.packet_list.packetSelected.connect(self._show_packet)
        self.details.nodeSelected.connect(self._show_field)
        self.bytes_pane.byteClicked.connect(
            lambda data, offset: self.details.select_byte(offset, data))
        self.filter_bar.applied.connect(self.apply_filter)
        self.filter_bar.problem.connect(lambda text: self.statusBar().showMessage(text, 8000))
        self.updater.rowsAdded.connect(self._rows_added)
        self.updater.progress.connect(self._filter_progress)
        self.updater.caughtUp.connect(self._filter_done)
        self.updater.analysisProgress.connect(self._analysis_progress)
        self.details.filterRequested.connect(self._field_filter)
        self.packet_list.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.packet_list.customContextMenuRequested.connect(self._packet_menu)

    # --- capture ----------------------------------------------------------------------------

    @property
    def capturing(self) -> bool:
        return self.worker is not None

    def refresh_interfaces(self) -> None:
        self.interface_box.clear()
        try:
            self._interfaces = interfaces.list_interfaces()
        except npcap.PcapError as exc:
            self._interfaces = []
            self.interface_box.addItem("Npcap is not installed")
            self.interface_box.setToolTip(str(exc))
            self._update_ui()
            return
        wanted = self.settings.value("capture/interface", "")
        default = interfaces.default_interface(self._interfaces) if self._interfaces else None
        for iface in self._interfaces:
            ipv4 = ", ".join(str(a.address) for a in iface.ipv4) or "no IPv4"
            self.interface_box.addItem(f"{iface.display_name}   ({ipv4})", iface.name)
            self.interface_box.setItemData(self.interface_box.count() - 1, iface.description,
                                           Qt.ItemDataRole.ToolTipRole)
        names = [i.name for i in self._interfaces]
        choice = wanted if wanted in names else (default.name if default else None)
        if choice:
            self.interface_box.setCurrentIndex(names.index(choice))
        self._update_ui()

    def selected_interface(self) -> Interface | None:
        name = self.interface_box.currentData()
        return next((i for i in self._interfaces if i.name == name), None)

    def _check_capture_filter(self, text: str) -> str | None:
        try:
            return check_capture_filter(text)
        except npcap.PcapError:
            return None  # can't check without Npcap; starting the capture will say so

    def start_capture(self, device: str | None = None, capture_filter: str | None = None,
                      *, ask: bool = True) -> bool:
        if self.capturing:
            return False
        if ask and not self._confirm_discard():
            return False
        iface = (next((i for i in self._interfaces if i.name == device), None) if device
                 else self.selected_interface())
        if iface is None:
            self._error("No interface", "Choose an interface to capture on.")
            return False
        bpf = self.capture_filter.text().strip() if capture_filter is None else capture_filter
        if self.separate_process_action.isChecked():
            return self._start_capture_process(iface, bpf)
        netmask = iface.ipv4_netmask
        try:
            capture = LiveCapture(
                iface.name, CaptureOptions(capture_filter=bpf),
                netmask=npcap.PCAP_NETMASK_UNKNOWN if netmask is None else netmask)
        except npcap.PcapError as exc:
            self._error("Can't start the capture", f"{iface.display_name}: {exc}")
            return False
        described = InterfaceInfo(
            capture.link_type, capture.snaplen, name=iface.name, description=iface.display_name,
            filter=bpf, os=f"{platform.system()} {platform.release()}")
        self._set_store(PacketStore.live([described]), f"Capturing from {iface.display_name}")
        self.unsaved = True
        self.dropped = 0
        self.last_capture = (iface.name, bpf)
        self.settings.setValue("capture/interface", iface.name)
        self.settings.setValue("capture/filter", bpf)
        worker = CaptureWorker(capture, self.store, self)
        worker.failed.connect(lambda text: self._error("Capture failed", text))
        # Tie the signal to *this* worker: after a restart, the old worker's (late) signal
        # must not be mistaken for the new one finishing.
        worker.finished.connect(lambda w=worker: self._capture_finished(w))
        self.worker = worker
        worker.start()
        self.features.capture_started()
        self._update_ui()
        return True

    def _start_capture_process(self, iface: Interface, bpf: str) -> bool:
        """Capture with ``sniffer dumpcap`` in its own process; the store follows its file."""
        fd, path = tempfile.mkstemp(prefix="sniffer-", suffix=".pcapng")
        os.close(fd)
        process = CaptureProcess(iface.name, path, capture_filter=bpf)
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            process.start()
        except CaptureProcessError as exc:
            QApplication.restoreOverrideCursor()
            os.remove(path)
            self._error("Can't start the capture", f"{iface.display_name}: {exc}")
            return False
        QApplication.restoreOverrideCursor()
        try:
            store = PacketStore.follow(path, temporary=True)
        except (OSError, CaptureFileError) as exc:
            process.stop()
            self._error("Can't follow the capture", str(exc))
            return False
        self._set_store(store, f"Capturing from {iface.display_name}")
        self.unsaved = True
        self.dropped = 0
        self.last_capture = (iface.name, bpf)
        self.settings.setValue("capture/interface", iface.name)
        self.settings.setValue("capture/filter", bpf)
        worker = ProcessCaptureWorker(process, store, self)
        worker.failed.connect(lambda text: self._error("Capture failed", text))
        worker.finished.connect(lambda w=worker: self._capture_finished(w))
        self.worker = worker
        worker.start()
        self.features.capture_started()
        if process.warning:
            self.statusBar().showMessage(f"Warning: {process.warning}", 10000)
        self._update_ui()
        return True

    def _save_capture_mode(self) -> None:
        self.settings.setValue("capture/separate_process",
                               self.separate_process_action.isChecked())

    def stop_capture(self) -> None:
        worker = self.worker
        if worker is None:
            return
        worker.stop()
        worker.wait(5000)
        self._capture_finished(worker)

    def _capture_finished(self, worker: CaptureWorker) -> None:
        if worker is not self.worker:
            return  # an earlier capture, or already handled
        self.worker = None
        if worker.isFinished():
            worker.capture.close()  # never while its thread may still be reading
        else:
            worker.finished.connect(worker.capture.close)
        self.dropped = worker.stats.dropped
        self.features.capture_stopped()
        if self.source.startswith("Capturing from "):
            self.source = self.source.removeprefix("Capturing from ") + " (stopped)"
        self.updater.tick()
        self._update_ui()

    def restart_capture(self) -> None:
        if self.last_capture is None:
            return
        self.stop_capture()
        self.unsaved = False  # restarting throws the old packets away, like Wireshark
        self.start_capture(*self.last_capture, ask=False)

    # --- files ------------------------------------------------------------------------------

    def open_dialog(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Open capture file", self._last_dir(),
                                              CAPTURE_FILES)
        if path:
            self.open_file(path)

    def open_file(self, path: str, *, ask: bool = True) -> bool:
        if self.capturing:
            self.stop_capture()
        if ask and not self._confirm_discard():
            return False
        try:
            store = PacketStore.open(path)
        except (OSError, CaptureFileError) as exc:
            self._error("Can't open the file", f"{path}\n\n{exc}")
            return False
        self._set_store(store, os.path.basename(path))
        self.unsaved = False
        self.dropped = None
        self.settings.setValue("files/last_dir", os.path.dirname(os.path.abspath(path)))
        self._remember_recent(os.path.abspath(path))
        if store.warning:
            self.statusBar().showMessage(f"Warning: {store.warning}", 15000)
        self._update_ui()
        return True

    def save_dialog(self) -> bool:
        if self.store is None or self.capturing:
            return False
        path, chosen = QFileDialog.getSaveFileName(self, "Save packets as", self._last_dir(),
                                                   SAVE_FORMATS)
        if not path:
            return False
        if not os.path.splitext(path)[1]:
            path += ".pcap" if chosen.startswith("pcap ") else ".pcapng"
        return self.save_to(path)

    def save_to(self, path: str, indexes=None) -> bool:
        try:
            count = self.store.export(path, indexes,
                                      extra_comments=self.features.extra_comments())
        except (OSError, CaptureFileError) as exc:
            self._error("Can't save", f"{path}\n\n{exc}")
            return False
        if indexes is None:
            self.unsaved = False
            self.source = os.path.basename(path)
        self._remember_recent(os.path.abspath(path))
        self.statusBar().showMessage(f"Saved {count:,} packets to {path}", 8000)
        self._update_ui()
        return True

    def export_dialog(self) -> None:
        if self.store is None:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export displayed packets",
                                              self._last_dir(), SAVE_FORMATS)
        if path:
            rows = range(self.model.rowCount())
            self.save_to(path, [self.model.packet_index(r) for r in rows])

    def close_capture(self) -> bool:
        if self.capturing:
            self.stop_capture()
        if not self._confirm_discard():
            return False
        self._set_store(None, "")
        self.unsaved = False
        self.dropped = None
        self._update_ui()
        return True

    def _set_store(self, store: PacketStore | None, source: str) -> None:
        old, self.store = self.store, store
        self.source = source
        if store is not None:
            store.set_colorizer(self._colorizer)
        self.features.store_changed(store)
        self.model.set_store(store)
        self.details.show_dissection(None)
        self.bytes_pane.set_sources(b"")
        self.updater.reset()
        if old is not None:
            old.close()

    # --- display filter ---------------------------------------------------------------------

    def apply_filter(self, display_filter) -> None:
        self._pending_select = self._selected_packet()
        self.updater.set_filter(display_filter)

    def _filter_progress(self, checked: int, total: int) -> None:
        if total > 2000:  # only worth a progress bar for big captures
            self.progress.setMaximum(total)
            self.progress.setValue(checked)
            self.progress.setFormat("Filtering %p%")
            self.progress.show()

    def _filter_done(self) -> None:
        self.progress.hide()
        self._update_status()

    def _analysis_progress(self, done: int, total: int) -> None:
        if done >= total:
            self.progress.hide()
            if self.model.resolve is not None:
                self.model.refresh()  # names learned along the way
        elif total - done > 2000:
            self.progress.setMaximum(total)
            self.progress.setValue(done)
            self.progress.setFormat("Analyzing %p%")
            self.progress.show()

    def _field_filter(self, expression: str, apply: bool) -> None:
        self.filter_bar.set_text(expression)
        if apply:
            self.filter_bar.apply()
        else:
            self._focus_filter()

    # --- coloring and name resolution ---------------------------------------------------------

    def apply_coloring(self) -> None:
        enabled = self.colorize_action.isChecked()
        features = getattr(self, "features", None)
        rules = (features.plugin_color_rules() if features else []) + self.rules  # plugins first
        self._colorizer = Colorizer(rules) if enabled else None
        self.model.colors = ([(QColor(r.foreground), QColor(r.background)) for r in rules]
                             if enabled else None)
        if self.store is not None:
            self.store.set_colorizer(self._colorizer)
        self.model.refresh()
        self.settings.setValue("view/colorize", enabled)
        if self._colorizer is not None and self._colorizer.errors:
            names = ", ".join(rules[i].name for i in self._colorizer.errors)
            self.statusBar().showMessage(f"Coloring rules skipped (invalid filter): {names}", 10000)

    def edit_coloring_rules(self) -> None:
        dialog = ColoringRulesDialog(self.rules, self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self.rules = dialog.rules()
            save_rules(self.rules)
            self.apply_coloring()

    def update_resolution(self) -> None:
        names, macs = self.resolve_names_action.isChecked(), self.resolve_vendors_action.isChecked()
        self.settings.setValue("view/resolve_names", names)
        self.settings.setValue("view/resolve_vendors", macs)

        def resolve(text: str) -> str:
            if names and self.store is not None and text in self.store.names:
                return self.store.names[text]
            if macs and len(text) == 17 and text.count(":") == 5:
                return vendors().label(text)
            return text

        self.model.resolve = resolve if (names or macs) else None
        self.model.refresh()

    # --- analysis -------------------------------------------------------------------------------

    def follow_stream(self, kind: str | None = None) -> FollowDialog | None:
        index = self._selected_packet()
        if index < 0 or self.store is None:
            self.statusBar().showMessage("Select a packet of the stream to follow first", 6000)
            return None
        which = stream_of(self.store.dissect(index))
        if which is None or (kind is not None and which[0] != kind):
            wanted = (kind or "TCP or UDP").upper()
            self.statusBar().showMessage(f"The selected packet isn't part of a {wanted} stream",
                                         6000)
            return None
        QGuiApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            stream = follow(self.store, *which)
        finally:
            QGuiApplication.restoreOverrideCursor()
        dialog = FollowDialog(stream, self, on_filter=self._apply_filter_text)
        dialog.show()
        return dialog

    def show_statistics(self, tab: str = "hierarchy") -> StatisticsDialog | None:
        if self.store is None or len(self.store) == 0:
            self.statusBar().showMessage("Open or capture some packets first", 6000)
            return None
        progress = QProgressDialog("Computing statistics...", "Cancel", 0, len(self.store), self)
        progress.setWindowTitle("Statistics - sniffer")
        progress.setMinimumDuration(400)
        progress.setWindowModality(Qt.WindowModality.WindowModal)

        def report(done: int, total: int) -> bool:
            progress.setValue(done)
            QApplication.processEvents()
            return not progress.wasCanceled()

        stats = Statistics.of_store(self.store, progress=report,
                                    interval_ns=io_interval_ns(self.store))
        progress.close()
        if stats is None:
            return None
        dialog = StatisticsDialog(stats, self, tab=tab, on_filter=self._apply_filter_text,
                                  on_go_to=self.go_to_packet)
        dialog.show()
        return dialog

    def go_to_packet(self, number: int) -> bool:
        if self.packet_list.select_packet(number - 1):
            return True
        self.statusBar().showMessage(f"Packet {number} is hidden by the display filter", 6000)
        return False

    def _apply_filter_text(self, expression: str) -> None:
        self.filter_bar.set_text(expression)
        self.filter_bar.apply()

    def _packet_menu(self, position) -> None:
        index = self._selected_packet()
        if index < 0 or self.store is None:
            return
        which = stream_of(self.store.dissect(index))
        menu = QMenu(self)
        follow_tcp = menu.addAction("Follow TCP Stream")
        follow_udp = menu.addAction("Follow UDP Stream")
        follow_tcp.setEnabled(bool(which) and which[0] == "tcp")
        follow_udp.setEnabled(bool(which) and which[0] == "udp")
        conversation = menu.addAction("Filter This Conversation")
        conversation.setEnabled(which is not None)
        menu.addSeparator()
        menu.addAction(self.features.mark_action)
        menu.addAction(self.features.comment_action)
        menu.addSeparator()
        copy = menu.addAction("Copy Summary Line")
        chosen = menu.exec(self.packet_list.viewport().mapToGlobal(position))
        if chosen is follow_tcp:
            self.follow_stream("tcp")
        elif chosen is follow_udp:
            self.follow_stream("udp")
        elif chosen is conversation:
            self._apply_filter_text(f"{which[0]}.stream == {which[1]}")
        elif chosen is copy:
            row = self.store.row(index)
            QGuiApplication.clipboard().setText(
                f"{row.number}\t{row.relative_ns / 1e9:.6f}\t{row.source}\t{row.destination}\t"
                f"{row.protocol}\t{row.length}\t{row.info}")

    def _rows_added(self) -> None:
        if self._pending_select >= 0 and self.packet_list.select_packet(self._pending_select):
            self._pending_select = -1
        elif self.capturing and self.autoscroll_action.isChecked():
            self.packet_list.scrollToBottom()
        self._update_status()

    # --- selection --------------------------------------------------------------------------

    def selected_dissection(self):
        """The selected packet's dissection, or None."""
        index = self._selected_packet()
        return self.store.dissect(index) if index >= 0 and self.store is not None else None

    def _selected_packet(self) -> int:
        current = self.packet_list.currentIndex()
        return self.model.packet_index(current.row()) if current.isValid() else -1

    def _show_packet(self, index: int) -> None:
        if index < 0 or self.store is None:
            self.details.show_dissection(None)
            self.bytes_pane.set_sources(b"")
            return
        dissection = self.store.dissect(index)
        self.details.show_dissection(dissection)
        self.bytes_pane.set_sources(dissection.frame.data,
                                    [(s.name, s.data) for s in dissection.sources])

    def _show_field(self, node: Node | None) -> None:
        if node is None or node.buffer is None or node.length <= 0:
            self.bytes_pane.clear_highlight()
            if node is not None and node.field is not None:
                self.statusBar().showMessage(f"{node.field.name} ({node.field.abbrev})")
            return
        self.bytes_pane.show_node(node)
        if node.field is not None:
            what = "" if node.field.is_protocol else f" ({node.field.abbrev})"
            where = "" if node.buffer.name == "Frame" else f" of {node.buffer.name}"
            self.statusBar().showMessage(f"{node.field.name}{what}, {node.length} bytes "
                                         f"at offset {node.absolute_offset}{where}")

    # --- window state -----------------------------------------------------------------------

    def _update_ui(self) -> None:
        has_npcap = bool(self._interfaces)
        has_packets = self.store is not None and len(self.store) > 0
        self.start_action.setEnabled(has_npcap and not self.capturing)
        self.stop_action.setEnabled(self.capturing)
        self.restart_action.setEnabled(self.capturing)
        self.interface_box.setEnabled(has_npcap and not self.capturing)
        self.separate_process_action.setEnabled(not self.capturing)
        self.capture_filter.setEnabled(has_npcap and not self.capturing)
        self.save_action.setEnabled(has_packets and not self.capturing)
        self.export_action.setEnabled(has_packets and not self.capturing)
        self.close_action.setEnabled(self.store is not None)
        mark = " *" if self.unsaved and not self.capturing else ""
        self.setWindowTitle(f"{self.source}{mark} - sniffer" if self.source else "sniffer")
        self._update_status()

    def _update_status(self) -> None:
        if self.worker is not None:
            self.dropped = self.worker.stats.dropped
        if self.store is None:
            self.counts_label.setText("No packets")
            return
        total, shown = len(self.store), self.model.rowCount()
        text = f"Packets: {total:,}"
        if self.model.filtered:
            share = shown / total * 100 if total else 0
            text += f"  ·  Displayed: {shown:,} ({share:.1f}%)"
        if self.dropped is not None:
            text += f"  ·  Dropped: {self.dropped:,}"
        self.counts_label.setText(text)

    def set_theme(self, theme: str) -> None:
        apply_theme(theme)
        for view in (self.packet_list, self.details, self.bytes_pane):
            view.apply_view_palette()
        self.theme_actions[theme].setChecked(True)
        self.settings.setValue("view/theme", theme)

    def _restore_settings(self) -> None:
        geometry = self.settings.value("window/geometry")
        if geometry is not None:
            self.restoreGeometry(geometry)
        sizes = self.settings.value("window/splitter")
        if sizes is not None:
            self.splitter.restoreState(sizes)
        state = self.settings.value("window/state")
        if state is not None:
            self.restoreState(state)  # which panels are open, and where
        self.set_theme(self.settings.value("view/theme", "system"))
        self.autoscroll_action.setChecked(
            self.settings.value("view/autoscroll", True, type=bool))
        self.capture_filter.setText(self.settings.value("capture/filter", ""))
        self.separate_process_action.setChecked(
            self.settings.value("capture/separate_process", True, type=bool))
        self.colorize_action.setChecked(self.settings.value("view/colorize", True, type=bool))
        self.resolve_names_action.setChecked(
            self.settings.value("view/resolve_names", False, type=bool))
        self.resolve_vendors_action.setChecked(
            self.settings.value("view/resolve_vendors", True, type=bool))
        self.apply_coloring()
        self.update_resolution()

    def _save_settings(self) -> None:
        self.settings.setValue("window/geometry", self.saveGeometry())
        self.settings.setValue("window/splitter", self.splitter.saveState())
        self.settings.setValue("window/state", self.saveState())
        self.settings.setValue("view/autoscroll", self.autoscroll_action.isChecked())

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt API
        if self.capturing:
            self.stop_capture()
        if not self._confirm_discard():
            event.ignore()
            return
        self._save_settings()
        self.updater.stop()
        self.features.shutdown()
        self._set_store(None, "")
        event.accept()

    # --- drag and drop ----------------------------------------------------------------------

    def dragEnterEvent(self, event) -> None:  # noqa: N802 - Qt API
        if any(url.isLocalFile() for url in event.mimeData().urls()):
            event.acceptProposedAction()

    def dropEvent(self, event) -> None:  # noqa: N802 - Qt API
        files = [url.toLocalFile() for url in event.mimeData().urls() if url.isLocalFile()]
        if files:
            self.open_file(files[0])

    # --- helpers ----------------------------------------------------------------------------

    def _confirm_discard(self) -> bool:
        """Before losing an unsaved capture: Save, Discard or Cancel. True means go ahead."""
        if not self.unsaved or self.store is None or len(self.store) == 0:
            return True
        answer = QMessageBox.question(
            self, "Unsaved packets",
            f"Do you want to save the {len(self.store):,} captured packets first?",
            QMessageBox.StandardButton.Save | QMessageBox.StandardButton.Discard
            | QMessageBox.StandardButton.Cancel, QMessageBox.StandardButton.Save)
        if answer == QMessageBox.StandardButton.Save:
            return self.save_dialog()
        return answer == QMessageBox.StandardButton.Discard

    def _error(self, title: str, text: str) -> None:
        QMessageBox.critical(self, title, text)

    def _about(self) -> None:
        QMessageBox.about(self, "About sniffer",
                          f"<b>sniffer {__version__}</b><br>A customizable Wireshark-style "
                          f"packet sniffer.<br><br>{self._capture_library()}")

    def _capture_library(self) -> str:
        try:
            return npcap.load().version()
        except npcap.PcapError:
            return "Npcap is not installed."

    def _focus_filter(self) -> None:
        self.filter_bar.edit.setFocus()
        self.filter_bar.edit.selectAll()

    def _last_dir(self) -> str:
        return self.settings.value("files/last_dir", os.path.expanduser("~"))

    def _remember_recent(self, path: str) -> None:
        recent = [p for p in self.settings.value("files/recent", [], type=list) if p != path]
        self.settings.setValue("files/recent", [path, *recent][:MAX_RECENT])

    def _fill_recent_menu(self) -> None:
        self.recent_menu.clear()
        recent = self.settings.value("files/recent", [], type=list)
        for path in recent:
            self.recent_menu.addAction(path, lambda p=path: self.open_file(p))
        if not recent:
            self.recent_menu.addAction("(none)").setEnabled(False)
