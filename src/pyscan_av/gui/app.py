"""Application entry point for the PyScan-AV GUI."""

import sys

from PyQt6.QtWidgets import QApplication

from pyscan_av.gui.main_window import MainWindow


def run_gui() -> None:
    """Launch the PyScan-AV graphical interface."""
    app = QApplication(sys.argv)
    app.setApplicationName("PyScan-AV")
    app.setStyle("Fusion")

    window = MainWindow()
    window.show()

    sys.exit(app.exec())


if __name__ == "__main__":
    run_gui()
