"""Tests for quarantine functionality."""

import tempfile
from pathlib import Path

from pyscan_av.quarantine import Quarantine


def test_quarantine_file():
    with tempfile.TemporaryDirectory() as tmpdir:
        quarantine_dir = Path(tmpdir) / "quarantine"
        q = Quarantine(quarantine_dir)

        test_file = Path(tmpdir) / "malware.exe"
        test_file.write_bytes(b"bad content")

        dest = q.quarantine_file(test_file, reason="test detection")

        assert dest.exists()
        assert not test_file.exists()
        assert len(q.list_quarantined()) == 1


def test_restore_file():
    with tempfile.TemporaryDirectory() as tmpdir:
        quarantine_dir = Path(tmpdir) / "quarantine"
        q = Quarantine(quarantine_dir)

        test_file = Path(tmpdir) / "file.txt"
        test_file.write_bytes(b"content")

        q.quarantine_file(test_file, reason="test")
        items = q.list_quarantined()
        name = items[0]["quarantine_name"]

        restored = q.restore_file(name)

        assert restored is not None
        assert restored.exists()
        assert restored.read_bytes() == b"content"
        assert len(q.list_quarantined()) == 0


def test_delete_file():
    with tempfile.TemporaryDirectory() as tmpdir:
        quarantine_dir = Path(tmpdir) / "quarantine"
        q = Quarantine(quarantine_dir)

        test_file = Path(tmpdir) / "to_delete.txt"
        test_file.write_bytes(b"delete me")

        assert q.delete_file(test_file) is True
        assert not test_file.exists()


def test_clear_quarantine():
    with tempfile.TemporaryDirectory() as tmpdir:
        quarantine_dir = Path(tmpdir) / "quarantine"
        q = Quarantine(quarantine_dir)

        for i in range(3):
            f = Path(tmpdir) / f"file_{i}.txt"
            f.write_bytes(b"x")
            q.quarantine_file(f, reason="test")

        count = q.clear()
        assert count == 3
        assert len(q.list_quarantined()) == 0
