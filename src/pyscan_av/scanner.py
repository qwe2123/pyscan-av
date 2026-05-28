"""Core scanning logic: file traversal and hash computation."""

import hashlib
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path


class ThreatLevel(Enum):
    CLEAN = "clean"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"
    UNKNOWN = "unknown"


@dataclass
class ScanResult:
    """Result of scanning a single file."""

    file_path: Path
    sha256: str
    md5: str
    size: int
    threat_level: ThreatLevel = ThreatLevel.UNKNOWN
    detections: list[str] = field(default_factory=list)
    vt_positives: int = 0
    vt_total: int = 0
    yara_matches: list[str] = field(default_factory=list)

    @property
    def is_threat(self) -> bool:
        return self.threat_level in (ThreatLevel.SUSPICIOUS, ThreatLevel.MALICIOUS)


def compute_hashes(file_path: Path, chunk_size: int = 8192) -> tuple[str, str]:
    """Compute SHA-256 and MD5 hashes of a file."""
    sha256 = hashlib.sha256()
    md5 = hashlib.md5()

    with open(file_path, "rb") as f:
        while chunk := f.read(chunk_size):
            sha256.update(chunk)
            md5.update(chunk)

    return sha256.hexdigest(), md5.hexdigest()


def collect_files(
    target: Path,
    recursive: bool = True,
    max_size_mb: float = 100.0,
) -> list[Path]:
    """Collect files from a path (file or directory)."""
    max_size = int(max_size_mb * 1024 * 1024)
    files: list[Path] = []

    if target.is_file():
        if target.stat().st_size <= max_size:
            files.append(target)
        return files

    if not target.is_dir():
        return files

    iterator = target.rglob("*") if recursive else target.iterdir()
    for entry in iterator:
        if entry.is_file():
            try:
                if entry.stat().st_size <= max_size:
                    files.append(entry)
            except (PermissionError, OSError):
                continue

    return files


def scan_file(file_path: Path) -> ScanResult:
    """Create a basic ScanResult with hashes computed."""
    stat = file_path.stat()
    sha256, md5 = compute_hashes(file_path)

    return ScanResult(
        file_path=file_path,
        sha256=sha256,
        md5=md5,
        size=stat.st_size,
    )
