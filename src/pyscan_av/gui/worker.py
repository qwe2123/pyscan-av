"""Background worker for scanning without blocking the GUI."""

from pathlib import Path

from PyQt6.QtCore import QObject, pyqtSignal

from pyscan_av.scanner import ScanResult, ThreatLevel, collect_files, scan_file
from pyscan_av.virustotal import VirusTotalClient, VTConfig
from pyscan_av.yara_scanner import YaraScanner


class ScanWorker(QObject):
    """Runs scanning in a background thread."""

    progress = pyqtSignal(int, int)  # current, total
    file_scanned = pyqtSignal(object)  # ScanResult
    status = pyqtSignal(str)
    finished = pyqtSignal(list)  # list[ScanResult]
    error = pyqtSignal(str)

    def __init__(
        self,
        target: Path,
        recursive: bool = True,
        max_size_mb: float = 100.0,
        vt_api_key: str = "",
        yara_rules_path: str = "",
    ) -> None:
        super().__init__()
        self._target = target
        self._recursive = recursive
        self._max_size_mb = max_size_mb
        self._vt_api_key = vt_api_key
        self._yara_rules_path = yara_rules_path
        self._cancelled = False

    def cancel(self) -> None:
        self._cancelled = True

    def run(self) -> None:
        try:
            self._do_scan()
        except Exception as e:
            self.error.emit(str(e))

    def _do_scan(self) -> None:
        self.status.emit("Collecting files...")
        files = collect_files(
            self._target,
            recursive=self._recursive,
            max_size_mb=self._max_size_mb,
        )

        if not files:
            self.status.emit("No files found")
            self.finished.emit([])
            return

        total = len(files)
        self.status.emit(f"Found {total} file(s). Initializing scanners...")

        vt_client: VirusTotalClient | None = None
        yara_scanner: YaraScanner | None = None

        if self._vt_api_key:
            vt_client = VirusTotalClient(VTConfig(api_key=self._vt_api_key))

        if self._yara_rules_path:
            try:
                yara_scanner = YaraScanner(Path(self._yara_rules_path))
                if not yara_scanner.has_rules:
                    yara_scanner = None
            except RuntimeError:
                yara_scanner = None
        else:
            try:
                yara_scanner = YaraScanner()
                if not yara_scanner.has_rules:
                    yara_scanner = None
            except RuntimeError:
                yara_scanner = None

        results: list[ScanResult] = []

        for i, file_path in enumerate(files):
            if self._cancelled:
                self.status.emit("Scan cancelled")
                break

            self.status.emit(f"Scanning: {file_path.name}")
            self.progress.emit(i + 1, total)

            try:
                result = scan_file(file_path)
            except (PermissionError, OSError):
                continue

            if yara_scanner:
                result = yara_scanner.enrich_result(result)

            if vt_client:
                result = vt_client.enrich_result(result)

            if result.threat_level == ThreatLevel.UNKNOWN:
                result.threat_level = ThreatLevel.CLEAN

            results.append(result)
            self.file_scanned.emit(result)

        if vt_client:
            vt_client.close()

        if not self._cancelled:
            threats = sum(1 for r in results if r.is_threat)
            self.status.emit(
                f"Scan complete: {len(results)} files, {threats} threat(s) found"
            )

        self.finished.emit(results)
