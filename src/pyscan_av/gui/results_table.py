"""Results table widget for displaying scan results."""

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QBrush, QColor
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QHeaderView,
    QTableWidget,
    QTableWidgetItem,
)

from pyscan_av.scanner import ScanResult, ThreatLevel

COLUMNS = ["File", "Size", "SHA-256", "Status", "Detections", "VT", "YARA"]

THREAT_COLORS = {
    ThreatLevel.CLEAN: QColor(200, 255, 200),
    ThreatLevel.SUSPICIOUS: QColor(255, 255, 180),
    ThreatLevel.MALICIOUS: QColor(255, 180, 180),
    ThreatLevel.UNKNOWN: QColor(240, 240, 240),
}


class ResultsTable(QTableWidget):
    """Table widget for scan results with color-coded threat levels."""

    def __init__(self) -> None:
        super().__init__()
        self.setColumnCount(len(COLUMNS))
        self.setHorizontalHeaderLabels(COLUMNS)
        self.setAlternatingRowColors(True)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setSortingEnabled(True)
        self.verticalHeader().setVisible(False)

        header = self.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col in range(1, len(COLUMNS)):
            header.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)

        self._results: list[ScanResult] = []

    def clear_results(self) -> None:
        self.setRowCount(0)
        self._results.clear()

    def add_result(self, result: ScanResult) -> None:
        self._results.append(result)
        row = self.rowCount()
        self.setRowCount(row + 1)

        bg = QBrush(THREAT_COLORS.get(result.threat_level, QColor(255, 255, 255)))

        items = [
            str(result.file_path),
            _format_size(result.size),
            result.sha256[:16] + "...",
            result.threat_level.value.upper(),
            ", ".join(result.detections) if result.detections else "—",
            f"{result.vt_positives}/{result.vt_total}" if result.vt_total > 0 else "—",
            ", ".join(result.yara_matches) if result.yara_matches else "—",
        ]

        for col, text in enumerate(items):
            item = QTableWidgetItem(text)
            item.setBackground(bg)
            if col == 3:
                item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            self.setItem(row, col, item)

    def get_results(self) -> list[ScanResult]:
        return self._results.copy()

    def get_threats(self) -> list[ScanResult]:
        return [r for r in self._results if r.is_threat]


def _format_size(size: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024:
            return f"{size:.1f} {unit}" if unit != "B" else f"{size} {unit}"
        size /= 1024  # type: ignore[assignment]
    return f"{size:.1f} TB"
