"""Main application window for PyScan-AV."""

from pathlib import Path

from PyQt6.QtCore import QThread
from PyQt6.QtGui import QAction
from PyQt6.QtWidgets import (
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from pyscan_av.gui.quarantine_tab import QuarantineTab
from pyscan_av.gui.results_table import ResultsTable
from pyscan_av.gui.settings_dialog import SettingsDialog, load_settings
from pyscan_av.gui.worker import ScanWorker
from pyscan_av.quarantine import Quarantine


class MainWindow(QMainWindow):
    """Main window of PyScan-AV."""

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("PyScan-AV — Antivirus Scanner")
        self.setMinimumSize(900, 600)

        self._worker: ScanWorker | None = None
        self._thread: QThread | None = None
        self._settings = load_settings()

        self._setup_menubar()
        self._setup_ui()

    def _setup_menubar(self) -> None:
        menubar = self.menuBar()

        file_menu = menubar.addMenu("File")

        scan_action = QAction("Scan File...", self)
        scan_action.setShortcut("Ctrl+O")
        scan_action.triggered.connect(self._browse_file)
        file_menu.addAction(scan_action)

        scan_dir_action = QAction("Scan Directory...", self)
        scan_dir_action.setShortcut("Ctrl+D")
        scan_dir_action.triggered.connect(self._browse_directory)
        file_menu.addAction(scan_dir_action)

        file_menu.addSeparator()

        settings_action = QAction("Settings...", self)
        settings_action.setShortcut("Ctrl+,")
        settings_action.triggered.connect(self._open_settings)
        file_menu.addAction(settings_action)

        file_menu.addSeparator()

        quit_action = QAction("Quit", self)
        quit_action.setShortcut("Ctrl+Q")
        quit_action.triggered.connect(self.close)
        file_menu.addAction(quit_action)

        actions_menu = menubar.addMenu("Actions")

        quarantine_action = QAction("Quarantine Threats", self)
        quarantine_action.triggered.connect(self._quarantine_threats)
        actions_menu.addAction(quarantine_action)

        delete_action = QAction("Delete Threats", self)
        delete_action.triggered.connect(self._delete_threats)
        actions_menu.addAction(delete_action)

    def _setup_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        layout = QVBoxLayout(central)

        # Controls bar
        controls = QHBoxLayout()

        self._scan_file_btn = QPushButton("Scan File")
        self._scan_file_btn.clicked.connect(self._browse_file)
        controls.addWidget(self._scan_file_btn)

        self._scan_dir_btn = QPushButton("Scan Directory")
        self._scan_dir_btn.clicked.connect(self._browse_directory)
        controls.addWidget(self._scan_dir_btn)

        self._stop_btn = QPushButton("Stop")
        self._stop_btn.setEnabled(False)
        self._stop_btn.setStyleSheet("QPushButton { color: red; }")
        self._stop_btn.clicked.connect(self._stop_scan)
        controls.addWidget(self._stop_btn)

        controls.addStretch()

        self._settings_btn = QPushButton("Settings")
        self._settings_btn.clicked.connect(self._open_settings)
        controls.addWidget(self._settings_btn)

        layout.addLayout(controls)

        # Progress
        progress_layout = QHBoxLayout()
        self._progress_bar = QProgressBar()
        self._progress_bar.setVisible(False)
        progress_layout.addWidget(self._progress_bar)

        self._progress_label = QLabel()
        progress_layout.addWidget(self._progress_label)
        layout.addLayout(progress_layout)

        # Tabs
        self._tabs = QTabWidget()

        # Scan results tab
        self._results_table = ResultsTable()
        self._tabs.addTab(self._results_table, "Scan Results")

        # Quarantine tab
        self._quarantine_tab = QuarantineTab()
        self._tabs.addTab(self._quarantine_tab, "Quarantine")

        layout.addWidget(self._tabs)

        # Status bar
        self._status_label = QLabel("Ready")
        self.statusBar().addWidget(self._status_label, 1)

        # Threat action buttons at bottom
        action_layout = QHBoxLayout()
        action_layout.addStretch()

        self._quarantine_btn = QPushButton("Quarantine Threats")
        self._quarantine_btn.setEnabled(False)
        self._quarantine_btn.clicked.connect(self._quarantine_threats)
        action_layout.addWidget(self._quarantine_btn)

        self._delete_btn = QPushButton("Delete Threats")
        self._delete_btn.setEnabled(False)
        self._delete_btn.setStyleSheet("QPushButton { color: red; }")
        self._delete_btn.clicked.connect(self._delete_threats)
        action_layout.addWidget(self._delete_btn)

        layout.addLayout(action_layout)

    def _browse_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select File to Scan")
        if path:
            self._start_scan(Path(path))

    def _browse_directory(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Select Directory to Scan")
        if path:
            self._start_scan(Path(path))

    def _open_settings(self) -> None:
        dialog = SettingsDialog(self)
        if dialog.exec():
            self._settings = dialog.get_settings()

    def _start_scan(self, target: Path) -> None:
        if self._thread and self._thread.isRunning():
            QMessageBox.warning(self, "Busy", "A scan is already running.")
            return

        self._results_table.clear_results()
        self._settings = load_settings()

        self._worker = ScanWorker(
            target=target,
            recursive=self._settings.get("recursive", True),
            max_size_mb=self._settings.get("max_size_mb", 100.0),
            vt_api_key=self._settings.get("vt_api_key", ""),
            yara_rules_path=self._settings.get("yara_rules_path", ""),
        )

        self._thread = QThread()
        self._worker.moveToThread(self._thread)

        self._thread.started.connect(self._worker.run)
        self._worker.progress.connect(self._on_progress)
        self._worker.file_scanned.connect(self._on_file_scanned)
        self._worker.status.connect(self._on_status)
        self._worker.finished.connect(self._on_finished)
        self._worker.error.connect(self._on_error)

        self._set_scanning_state(True)
        self._tabs.setCurrentIndex(0)
        self._thread.start()

    def _stop_scan(self) -> None:
        if self._worker:
            self._worker.cancel()

    def _set_scanning_state(self, scanning: bool) -> None:
        self._scan_file_btn.setEnabled(not scanning)
        self._scan_dir_btn.setEnabled(not scanning)
        self._stop_btn.setEnabled(scanning)
        self._progress_bar.setVisible(scanning)
        self._quarantine_btn.setEnabled(not scanning)
        self._delete_btn.setEnabled(not scanning)

        if scanning:
            self._progress_bar.setValue(0)

    def _on_progress(self, current: int, total: int) -> None:
        self._progress_bar.setMaximum(total)
        self._progress_bar.setValue(current)
        self._progress_label.setText(f"{current}/{total}")

    def _on_file_scanned(self, result: object) -> None:
        from pyscan_av.scanner import ScanResult

        if isinstance(result, ScanResult):
            self._results_table.add_result(result)

    def _on_status(self, message: str) -> None:
        self._status_label.setText(message)

    def _on_finished(self, results: list) -> None:
        self._set_scanning_state(False)
        self._progress_bar.setVisible(False)
        self._progress_label.clear()

        threats = self._results_table.get_threats()
        self._quarantine_btn.setEnabled(len(threats) > 0)
        self._delete_btn.setEnabled(len(threats) > 0)

        if self._thread:
            self._thread.quit()
            self._thread.wait()

    def _on_error(self, message: str) -> None:
        self._set_scanning_state(False)
        self._progress_bar.setVisible(False)
        QMessageBox.critical(self, "Scan Error", message)

        if self._thread:
            self._thread.quit()
            self._thread.wait()

    def _quarantine_threats(self) -> None:
        threats = self._results_table.get_threats()
        if not threats:
            QMessageBox.information(self, "Info", "No threats detected.")
            return

        reply = QMessageBox.question(
            self,
            "Confirm Quarantine",
            f"Quarantine {len(threats)} detected threat(s)?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )

        if reply == QMessageBox.StandardButton.Yes:
            quarantine = Quarantine()
            count = 0
            for result in threats:
                try:
                    quarantine.quarantine_file(
                        result.file_path,
                        reason="; ".join(result.detections),
                    )
                    count += 1
                except (PermissionError, OSError):
                    pass

            QMessageBox.information(
                self, "Done", f"Quarantined {count} file(s)."
            )
            self._quarantine_tab.refresh()

    def _delete_threats(self) -> None:
        threats = self._results_table.get_threats()
        if not threats:
            QMessageBox.information(self, "Info", "No threats detected.")
            return

        reply = QMessageBox.warning(
            self,
            "Confirm Deletion",
            f"PERMANENTLY delete {len(threats)} detected threat(s)?\n"
            "This cannot be undone!",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )

        if reply == QMessageBox.StandardButton.Yes:
            quarantine = Quarantine()
            count = 0
            for result in threats:
                if quarantine.delete_file(result.file_path):
                    count += 1

            QMessageBox.information(
                self, "Done", f"Deleted {count} file(s)."
            )
