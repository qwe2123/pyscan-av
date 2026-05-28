"""Quarantine management tab for the GUI."""

from PyQt6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QHeaderView,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from pyscan_av.quarantine import Quarantine


class QuarantineTab(QWidget):
    """Widget for managing quarantined files."""

    def __init__(self) -> None:
        super().__init__()
        self._quarantine = Quarantine()
        self._setup_ui()
        self.refresh()

    def _setup_ui(self) -> None:
        layout = QVBoxLayout(self)

        self._table = QTableWidget()
        self._table.setColumnCount(3)
        self._table.setHorizontalHeaderLabels(["Name", "Original Path", "Reason"])
        self._table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._table.verticalHeader().setVisible(False)

        header = self._table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)

        layout.addWidget(self._table)

        btn_layout = QHBoxLayout()

        self._restore_btn = QPushButton("Restore Selected")
        self._restore_btn.clicked.connect(self._restore_selected)
        btn_layout.addWidget(self._restore_btn)

        self._clear_btn = QPushButton("Clear All")
        self._clear_btn.setStyleSheet("QPushButton { color: red; }")
        self._clear_btn.clicked.connect(self._clear_all)
        btn_layout.addWidget(self._clear_btn)

        self._refresh_btn = QPushButton("Refresh")
        self._refresh_btn.clicked.connect(self.refresh)
        btn_layout.addWidget(self._refresh_btn)

        layout.addLayout(btn_layout)

    def refresh(self) -> None:
        items = self._quarantine.list_quarantined()
        self._table.setRowCount(len(items))

        for row, item in enumerate(items):
            self._table.setItem(row, 0, QTableWidgetItem(item["quarantine_name"]))
            self._table.setItem(row, 1, QTableWidgetItem(item["original_path"]))
            self._table.setItem(row, 2, QTableWidgetItem(item.get("reason", "")))

    def _restore_selected(self) -> None:
        rows = self._table.selectionModel().selectedRows()
        if not rows:
            QMessageBox.information(self, "Info", "Select a file to restore.")
            return

        for index in rows:
            name_item = self._table.item(index.row(), 0)
            if name_item:
                restored = self._quarantine.restore_file(name_item.text())
                if restored:
                    QMessageBox.information(
                        self, "Restored", f"File restored to: {restored}"
                    )
                else:
                    QMessageBox.warning(
                        self, "Error", f"Failed to restore: {name_item.text()}"
                    )

        self.refresh()

    def _clear_all(self) -> None:
        reply = QMessageBox.question(
            self,
            "Confirm",
            "Delete ALL quarantined files permanently?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if reply == QMessageBox.StandardButton.Yes:
            count = self._quarantine.clear()
            QMessageBox.information(self, "Done", f"Deleted {count} file(s).")
            self.refresh()
