"""Settings dialog for configuring API keys and scan options."""

import json
from pathlib import Path

from PyQt6.QtWidgets import (
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QDoubleSpinBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
)

SETTINGS_PATH = Path.home() / ".pyscan-av" / "settings.json"


def load_settings() -> dict:
    if SETTINGS_PATH.exists():
        with open(SETTINGS_PATH) as f:
            return json.load(f)
    return {}


def save_settings(settings: dict) -> None:
    SETTINGS_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(SETTINGS_PATH, "w") as f:
        json.dump(settings, f, indent=2)


class SettingsDialog(QDialog):
    """Dialog for configuring PyScan-AV settings."""

    def __init__(self, parent: "QWidget | None" = None) -> None:  # noqa: F821
        super().__init__(parent)
        self.setWindowTitle("Settings")
        self.setMinimumWidth(500)

        self._settings = load_settings()
        self._setup_ui()
        self._load_values()

    def _setup_ui(self) -> None:
        layout = QVBoxLayout(self)
        form = QFormLayout()

        self._vt_key = QLineEdit()
        self._vt_key.setPlaceholderText("Enter VirusTotal API key")
        self._vt_key.setEchoMode(QLineEdit.EchoMode.Password)
        form.addRow("VirusTotal API Key:", self._vt_key)

        yara_layout = QHBoxLayout()
        self._yara_path = QLineEdit()
        self._yara_path.setPlaceholderText("Path to YARA rules directory or file")
        yara_layout.addWidget(self._yara_path)
        browse_btn = QPushButton("Browse...")
        browse_btn.clicked.connect(self._browse_yara)
        yara_layout.addWidget(browse_btn)
        form.addRow("YARA Rules:", yara_layout)

        self._max_size = QDoubleSpinBox()
        self._max_size.setRange(0.1, 10000.0)
        self._max_size.setValue(100.0)
        self._max_size.setSuffix(" MB")
        form.addRow("Max File Size:", self._max_size)

        self._recursive = QCheckBox("Scan subdirectories")
        self._recursive.setChecked(True)
        form.addRow("Recursive:", self._recursive)

        layout.addLayout(form)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._save_and_accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _load_values(self) -> None:
        self._vt_key.setText(self._settings.get("vt_api_key", ""))
        self._yara_path.setText(self._settings.get("yara_rules_path", ""))
        self._max_size.setValue(self._settings.get("max_size_mb", 100.0))
        self._recursive.setChecked(self._settings.get("recursive", True))

    def _browse_yara(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Select YARA Rules Directory")
        if path:
            self._yara_path.setText(path)

    def _save_and_accept(self) -> None:
        self._settings["vt_api_key"] = self._vt_key.text()
        self._settings["yara_rules_path"] = self._yara_path.text()
        self._settings["max_size_mb"] = self._max_size.value()
        self._settings["recursive"] = self._recursive.isChecked()
        save_settings(self._settings)
        self.accept()

    def get_settings(self) -> dict:
        return {
            "vt_api_key": self._vt_key.text(),
            "yara_rules_path": self._yara_path.text(),
            "max_size_mb": self._max_size.value(),
            "recursive": self._recursive.isChecked(),
        }
