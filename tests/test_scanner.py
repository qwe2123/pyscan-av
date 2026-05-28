"""Tests for the core scanner module."""

import tempfile
from pathlib import Path

from pyscan_av.scanner import (
    ScanResult,
    ThreatLevel,
    collect_files,
    compute_hashes,
    scan_file,
)


def test_compute_hashes_known_content():
    with tempfile.NamedTemporaryFile(mode="wb", delete=False, suffix=".txt") as f:
        f.write(b"hello world")
        f.flush()
        path = Path(f.name)

    sha256, md5 = compute_hashes(path)

    assert sha256 == "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
    assert md5 == "5eb63bbbe01eeed093cb22bb8f5acdc3"
    path.unlink()


def test_collect_files_single_file():
    with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as f:
        f.write(b"test")
        path = Path(f.name)

    files = collect_files(path)
    assert files == [path]
    path.unlink()


def test_collect_files_directory():
    with tempfile.TemporaryDirectory() as tmpdir:
        p = Path(tmpdir)
        (p / "file1.txt").write_bytes(b"a")
        (p / "file2.txt").write_bytes(b"b")
        sub = p / "sub"
        sub.mkdir()
        (sub / "file3.txt").write_bytes(b"c")

        files = collect_files(p, recursive=True)
        assert len(files) == 3

        files_no_recurse = collect_files(p, recursive=False)
        assert len(files_no_recurse) == 2


def test_collect_files_max_size():
    with tempfile.TemporaryDirectory() as tmpdir:
        p = Path(tmpdir)
        (p / "small.txt").write_bytes(b"x" * 100)
        (p / "big.txt").write_bytes(b"x" * 2_000_000)

        files = collect_files(p, max_size_mb=1.0)
        assert len(files) == 1


def test_scan_file_returns_result():
    with tempfile.NamedTemporaryFile(mode="wb", delete=False, suffix=".bin") as f:
        f.write(b"test content for scanning")
        path = Path(f.name)

    result = scan_file(path)

    assert isinstance(result, ScanResult)
    assert result.file_path == path
    assert len(result.sha256) == 64
    assert len(result.md5) == 32
    assert result.size == 25
    assert result.threat_level == ThreatLevel.UNKNOWN
    path.unlink()


def test_scan_result_is_threat():
    result = ScanResult(
        file_path=Path("/tmp/test"),
        sha256="abc",
        md5="def",
        size=100,
        threat_level=ThreatLevel.MALICIOUS,
    )
    assert result.is_threat is True

    result.threat_level = ThreatLevel.CLEAN
    assert result.is_threat is False
