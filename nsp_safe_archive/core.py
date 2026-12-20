"""Core SHA-256 verified archive creation, bit-rot verification, and zero-overwrite restore."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import shutil
from pathlib import Path
from typing import Any

MANIFEST_NAME = "ARCHIVE_MANIFEST.json"
SUMS_NAME = "SHA256SUMS.txt"
UNDO_SCRIPT_NAME = "undo_restore.py"
PAYLOAD_DIR = "payload"

STANDALONE_UNDO_TEMPLATE = '''#!/usr/bin/env python3
"""Standalone, zero-dependency SHA-256 verifier & lossless restorer bundled by nsp-safe-archive.

Works on any computer with Python 3.10+ without installing nsp-safe-archive.

Usage:
    python undo_restore.py --verify-only
    python undo_restore.py --to ./restored_files
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def verify_archive(archive_dir: Path) -> tuple[bool, list[str], dict]:
    manifest_path = archive_dir / "ARCHIVE_MANIFEST.json"
    if not manifest_path.is_file():
        return False, [f"Missing {manifest_path}"], {}
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    payload = archive_dir / "payload"
    errors: list[str] = []
    expected_rels: set[str] = set()

    for entry in manifest.get("files", []):
        rel = entry["rel_path"]
        expected_rels.add(rel)
        fp = payload / Path(rel)
        if not fp.is_file():
            errors.append(f"MISSING: {rel}")
            continue
        actual_size = fp.stat().st_size
        if actual_size != entry["bytes"]:
            errors.append(f"SIZE_MISMATCH: {rel} (expected {entry['bytes']}, got {actual_size})")
            continue
        actual_sha = sha256_file(fp)
        if actual_sha != entry["sha256"]:
            errors.append(f"SHA256_MISMATCH: {rel} (expected {entry['sha256']}, got {actual_sha})")

    if payload.is_dir():
        for fp in payload.rglob("*"):
            if fp.is_file():
                rel = fp.relative_to(payload).as_posix()
                if rel not in expected_rels:
                    errors.append(f"UNEXPECTED_EXTRA_FILE: {rel}")

    return len(errors) == 0, errors, manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify or restore a SHA-256 verified nsp-safe-archive bundle.")
    parser.add_argument("--verify-only", action="store_true", help="Check SHA-256 hashes without restoring.")
    parser.add_argument("--to", type=Path, default=None, help="Destination directory for restored files.")
    parser.add_argument("--allow-overwrite", action="store_true", help="Allow overwriting existing destination files.")
    args = parser.parse_args(argv)

    archive_dir = Path(__file__).resolve().parent
    ok, errors, manifest = verify_archive(archive_dir)
    if not ok:
        print(f"ARCHIVE VERIFICATION FAILED ({len(errors)} errors):", file=sys.stderr)
        for err in errors[:30]:
            print(f"  - {err}", file=sys.stderr)
        return 2

    files = manifest.get("files", [])
    print(f"VERIFIED OK: {len(files)} files match SHA-256 manifest.")
    if args.verify_only:
        return 0

    if args.to is None:
        print("Pass --to <dest_dir> to restore files, or --verify-only to verify integrity.", file=sys.stderr)
        return 1

    dest = args.to.resolve()
    if dest == archive_dir or archive_dir in dest.parents:
        print("Error: --to destination must not be inside the archive directory.", file=sys.stderr)
        return 1

    payload = archive_dir / "payload"
    # Pre-check zero-overwrite before writing anything
    if not args.allow_overwrite:
        conflicts = [entry["rel_path"] for entry in files if (dest / Path(entry["rel_path"])).exists()]
        if conflicts:
            print(f"Refusing to overwrite {len(conflicts)} existing files (pass --allow-overwrite to replace):", file=sys.stderr)
            for c in conflicts[:15]:
                print(f"  - {c}", file=sys.stderr)
            return 3

    dest.mkdir(parents=True, exist_ok=True)
    for entry in files:
        rel = entry["rel_path"]
        src_fp = payload / Path(rel)
        dst_fp = dest / Path(rel)
        dst_fp.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_fp, dst_fp)
        if sha256_file(dst_fp) != entry["sha256"]:
            print(f"POST-RESTORE SHA256 MISMATCH: {rel}", file=sys.stderr)
            return 2

    print(f"RESTORED OK: {len(files)} files verified into {dest.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _collect_regular_files(source: Path) -> tuple[list[Path], list[str]]:
    files: list[Path] = []
    skipped_symlinks: list[str] = []

    if source.is_symlink():
        skipped_symlinks.append(source.name)
        return files, skipped_symlinks
    if source.is_file():
        return [source], skipped_symlinks

    for dirpath, dirnames, filenames in os.walk(source, followlinks=False):
        dp = Path(dirpath)
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            cand = dp / d
            if cand.is_symlink():
                skipped_symlinks.append(cand.relative_to(source).as_posix())
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fn in sorted(filenames):
            fp = dp / fn
            if fp.is_symlink():
                skipped_symlinks.append(fp.relative_to(source).as_posix())
                continue
            if fp.is_file():
                files.append(fp)
    return files, skipped_symlinks


def pack_archive(
    source: Path,
    archive_dir: Path,
    *,
    move: bool = False,
    summary_note: str = "",
) -> dict[str, Any]:
    """Create a SHA-256 verified archive bundle with bundled standalone undo_restore.py.

    If move=True, source files are deleted ONLY after 100% of archived payload files
    pass post-copy SHA-256 read-back verification.
    """
    source = source.resolve()
    archive_dir = archive_dir.resolve()

    if not source.exists():
        raise FileNotFoundError(f"Source does not exist: {source}")
    if archive_dir == source or (source.is_dir() and source in archive_dir.parents):
        raise ValueError("Archive output directory must not be the same as or inside source.")
    if archive_dir.exists() and any(archive_dir.iterdir()):
        raise ValueError("Archive output directory already exists and is not empty (strict zero-overwrite).")

    files, skipped_symlinks = _collect_regular_files(source)
    base_dir = source.parent if source.is_file() else source

    payload_root = archive_dir / PAYLOAD_DIR
    payload_root.mkdir(parents=True, exist_ok=True)

    entries: list[dict[str, Any]] = []
    sums_lines: list[str] = []
    total_bytes = 0

    for fp in files:
        rel = fp.relative_to(base_dir)
        rel_posix = rel.as_posix()
        src_sha = sha256_file(fp)
        src_stat = fp.stat()

        dst_fp = payload_root / rel
        dst_fp.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(fp, dst_fp)

        # Mandatory post-write read-back SHA-256 verification
        dst_sha = sha256_file(dst_fp)
        if dst_sha != src_sha:
            raise RuntimeError(
                f"Post-copy SHA-256 mismatch for {rel_posix} (expected {src_sha}, got {dst_sha}); originals untouched."
            )

        total_bytes += src_stat.st_size
        entries.append({
            "rel_path": rel_posix,
            "bytes": src_stat.st_size,
            "mtime_utc": dt.datetime.fromtimestamp(src_stat.st_mtime, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "sha256": dst_sha,
        })
        sums_lines.append(f"{dst_sha}  {PAYLOAD_DIR}/{rel_posix}")

    manifest: dict[str, Any] = {
        "schema": "nsp-safe-archive.manifest.v1",
        "created_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source_name": source.name,
        "mode": "move" if move else "copy",
        "summary_note": summary_note,
        "file_count": len(entries),
        "total_bytes": total_bytes,
        "skipped_symlinks": skipped_symlinks,
        "files": entries,
    }

    (archive_dir / MANIFEST_NAME).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (archive_dir / SUMS_NAME).write_bytes(("\n".join(sums_lines) + ("\n" if sums_lines else "")).encode("utf-8"))
    (archive_dir / UNDO_SCRIPT_NAME).write_text(STANDALONE_UNDO_TEMPLATE, encoding="utf-8")

    # Full independent verify pass before any optional move-delete
    ver = verify_archive(archive_dir)
    if not ver["verified"]:
        raise RuntimeError(f"Archive self-verification failed: {ver['errors']}")

    removed_originals = 0
    if move:
        for fp in files:
            fp.unlink()
            removed_originals += 1
        # Prune now-empty directories under source (never delete symlinks or non-empty dirs)
        if source.is_dir():
            for dirpath, dirnames, filenames in os.walk(source, topdown=False, followlinks=False):
                dp = Path(dirpath)
                if dp == source:
                    continue
                try:
                    if not any(dp.iterdir()):
                        dp.rmdir()
                except OSError:
                    pass

    return {
        "schema": "nsp-safe-archive.pack.v1",
        "archive_name": archive_dir.name,
        "file_count": len(entries),
        "total_bytes": total_bytes,
        "mode": "move" if move else "copy",
        "removed_originals": removed_originals,
        "skipped_symlinks": len(skipped_symlinks),
        "verified": True,
        "undo_script": UNDO_SCRIPT_NAME,
    }


def verify_archive(archive_dir: Path) -> dict[str, Any]:
    """Verify every file in an archive bundle against ARCHIVE_MANIFEST.json (bit-rot & tamper detection)."""
    archive_dir = archive_dir.resolve()
    manifest_path = archive_dir / MANIFEST_NAME
    if not manifest_path.is_file():
        return {"verified": False, "file_count": 0, "errors": [f"Missing {MANIFEST_NAME}"]}

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    payload = archive_dir / PAYLOAD_DIR
    errors: list[str] = []
    expected: set[str] = set()

    for entry in manifest.get("files", []):
        rel = entry["rel_path"]
        expected.add(rel)
        fp = payload / Path(rel)
        if not fp.is_file():
            errors.append(f"MISSING: {rel}")
            continue
        actual_size = fp.stat().st_size
        if actual_size != entry["bytes"]:
            errors.append(f"SIZE_MISMATCH: {rel} (expected {entry['bytes']}, got {actual_size})")
            continue
        actual_sha = sha256_file(fp)
        if actual_sha != entry["sha256"]:
            errors.append(f"SHA256_MISMATCH: {rel}")

    if payload.is_dir():
        for fp in payload.rglob("*"):
            if fp.is_file():
                rel = fp.relative_to(payload).as_posix()
                if rel not in expected:
                    errors.append(f"UNEXPECTED_EXTRA_FILE: {rel}")

    return {
        "schema": "nsp-safe-archive.verify.v1",
        "archive_name": archive_dir.name,
        "file_count": len(manifest.get("files", [])),
        "verified": len(errors) == 0,
        "errors": errors,
    }


def restore_archive(archive_dir: Path, dest: Path, *, allow_overwrite: bool = False) -> dict[str, Any]:
    """Verify an archive first, then losslessly restore all files with strict zero-overwrite default."""
    archive_dir = archive_dir.resolve()
    dest = dest.resolve()

    if dest == archive_dir or archive_dir in dest.parents:
        raise ValueError("Restore destination must not be inside the archive directory.")

    ver = verify_archive(archive_dir)
    if not ver["verified"]:
        raise RuntimeError(f"Refusing to restore corrupt archive: {ver['errors']}")

    manifest = json.loads((archive_dir / MANIFEST_NAME).read_text(encoding="utf-8"))
    payload = archive_dir / PAYLOAD_DIR
    files = manifest.get("files", [])

    if not allow_overwrite:
        conflicts = [e["rel_path"] for e in files if (dest / Path(e["rel_path"])).exists()]
        if conflicts:
            raise FileExistsError(f"Refusing to overwrite {len(conflicts)} existing file(s), e.g. {conflicts[0]}")

    dest.mkdir(parents=True, exist_ok=True)
    for entry in files:
        rel = entry["rel_path"]
        src_fp = payload / Path(rel)
        dst_fp = dest / Path(rel)
        dst_fp.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_fp, dst_fp)
        if sha256_file(dst_fp) != entry["sha256"]:
            raise RuntimeError(f"Post-restore SHA-256 verification failed for {rel}")

    return {
        "schema": "nsp-safe-archive.restore.v1",
        "archive_name": archive_dir.name,
        "dest_name": dest.name,
        "restored_files": len(files),
        "verified": True,
    }
