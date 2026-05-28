"""Quarantine and deletion of detected threats."""

import json
import shutil
import time
from pathlib import Path

DEFAULT_QUARANTINE_DIR = Path.home() / ".pyscan-av" / "quarantine"


class Quarantine:
    """Manages quarantined files."""

    def __init__(self, quarantine_dir: Path | None = None) -> None:
        self._dir = quarantine_dir or DEFAULT_QUARANTINE_DIR
        self._dir.mkdir(parents=True, exist_ok=True)
        self._manifest_path = self._dir / "manifest.json"
        self._manifest: list[dict] = self._load_manifest()

    def _load_manifest(self) -> list[dict]:
        if self._manifest_path.exists():
            with open(self._manifest_path) as f:
                return json.load(f)
        return []

    def _save_manifest(self) -> None:
        with open(self._manifest_path, "w") as f:
            json.dump(self._manifest, f, indent=2)

    def quarantine_file(self, file_path: Path, reason: str = "") -> Path:
        """Move a file to quarantine. Returns the quarantine path."""
        timestamp = int(time.time())
        quarantine_name = f"{timestamp}_{file_path.name}.quarantined"
        dest = self._dir / quarantine_name

        shutil.move(str(file_path), str(dest))

        entry = {
            "original_path": str(file_path),
            "quarantine_path": str(dest),
            "quarantine_name": quarantine_name,
            "reason": reason,
            "timestamp": timestamp,
        }
        self._manifest.append(entry)
        self._save_manifest()

        return dest

    def delete_file(self, file_path: Path) -> bool:
        """Permanently delete a file."""
        try:
            file_path.unlink()
            return True
        except (PermissionError, OSError):
            return False

    def restore_file(self, quarantine_name: str) -> Path | None:
        """Restore a file from quarantine to its original location."""
        for entry in self._manifest:
            if entry["quarantine_name"] == quarantine_name:
                src = Path(entry["quarantine_path"])
                dest = Path(entry["original_path"])

                if not src.exists():
                    return None

                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(src), str(dest))
                self._manifest.remove(entry)
                self._save_manifest()
                return dest

        return None

    def list_quarantined(self) -> list[dict]:
        """List all quarantined files."""
        return self._manifest.copy()

    def clear(self) -> int:
        """Delete all quarantined files. Returns count of deleted files."""
        count = 0
        for entry in self._manifest:
            path = Path(entry["quarantine_path"])
            if path.exists():
                path.unlink()
                count += 1
        self._manifest.clear()
        self._save_manifest()
        return count
