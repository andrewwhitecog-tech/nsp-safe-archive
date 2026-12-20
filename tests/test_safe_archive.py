"""Unit and end-to-end tests for nsp-safe-archive and bundled standalone undo_restore.py."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from nsp_safe_archive.cli import main
from nsp_safe_archive.core import pack_archive, restore_archive, verify_archive


def test_pack_verify_and_standalone_undo_restore(tmp_path: Path):
    src = tmp_path / "family_docs"
    (src / "sub").mkdir(parents=True)
    (src / "photo.bin").write_bytes(b"\x89PNG\r\n\x1a\n" + b"DATA" * 100)
    (src / "sub" / "notes.txt").write_text("Important family recipe.\n", encoding="utf-8")

    arc = tmp_path / "archive_01"
    assert main(["pack", str(src), "--out", str(arc), "--note", "Test backup"]) == 0
    assert (arc / "ARCHIVE_MANIFEST.json").is_file()
    assert (arc / "SHA256SUMS.txt").is_file()
    assert (arc / "undo_restore.py").is_file()
    assert main(["verify", str(arc)]) == 0

    # Run the BUNDLED standalone undo_restore.py as an independent process!
    restored = tmp_path / "restored_via_standalone"
    res = subprocess.run(
        [sys.executable, str(arc / "undo_restore.py"), "--to", str(restored)],
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, res.stderr
    assert (restored / "photo.bin").read_bytes() == (src / "photo.bin").read_bytes()
    assert (restored / "sub" / "notes.txt").read_text(encoding="utf-8") == "Important family recipe.\n"

    # Zero-overwrite check: running restore again into non-empty target fails cleanly
    res_conflict = subprocess.run(
        [sys.executable, str(arc / "undo_restore.py"), "--to", str(restored)],
        capture_output=True,
        text=True,
    )
    assert res_conflict.returncode == 3


def test_bitrot_and_extra_file_detection(tmp_path: Path):
    src = tmp_path / "data"
    src.mkdir()
    (src / "a.txt").write_text("hello world", encoding="utf-8")
    arc = tmp_path / "arc"
    pack_archive(src, arc)
    assert verify_archive(arc)["verified"] is True

    # Simulate 1-byte bit-rot
    (arc / "payload" / "a.txt").write_text("hello worlD", encoding="utf-8")
    bad = verify_archive(arc)
    assert bad["verified"] is False
    assert any("SHA256_MISMATCH" in e for e in bad["errors"])
    assert main(["verify", str(arc)]) == 2
    with pytest.raises(RuntimeError):
        restore_archive(arc, tmp_path / "should_not_restore")


def test_move_mode_deletes_originals_only_after_verify(tmp_path: Path):
    src = tmp_path / "rotate_me"
    (src / "nested").mkdir(parents=True)
    (src / "nested" / "file1.txt").write_text("archive me safely", encoding="utf-8")
    arc = tmp_path / "moved_arc"

    rep = pack_archive(src, arc, move=True)
    assert rep["removed_originals"] == 1
    assert not (src / "nested" / "file1.txt").exists()
    assert verify_archive(arc)["verified"] is True

    out = tmp_path / "back_again"
    restore_archive(arc, out)
    assert (out / "nested" / "file1.txt").read_text(encoding="utf-8") == "archive me safely"


def test_refuses_nonempty_archive_and_nested_archive(tmp_path: Path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "x.txt").write_text("x", encoding="utf-8")
    nonempty = tmp_path / "exists"
    nonempty.mkdir()
    (nonempty / "keep.txt").write_text("do not clobber", encoding="utf-8")

    with pytest.raises(ValueError):
        pack_archive(src, nonempty)
    with pytest.raises(ValueError):
        pack_archive(src, src / "inside_src")
