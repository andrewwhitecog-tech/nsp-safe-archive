# nsp-safe-archive

**SHA-256 verified, symlink-safe, zero-overwrite lossless folder & photo archiver with a bundled standalone `undo_restore.py` inside every archive (MIT License, Python 3.10+ stdlib only).**

Built for families backing up photos, students cleaning full drives, researchers archiving datasets, and journalists preserving records — so priceless files are never lost to silent corruption, interrupted copies, or proprietary backup formats.

## Why This Exists

- **Copy/paste doesn't prove integrity.** `nsp-safe-archive` hashes every file **before and after** writing (`SHA-256` read-back verification).
- **Future-proof 10-year restore.** Every archive bundle automatically contains a standalone, zero-dependency `undo_restore.py` plus standard Unix-LF `SHA256SUMS.txt` — you can verify and restore your files years later on any computer with Python, even without installing `nsp-safe-archive`.
- **Fail-closed `--move`.** Originals are deleted **only after** 100% of archived files pass independent SHA-256 verification.
- **Strict zero-overwrite.** Never clobbers an existing archive folder or destination file unless you explicitly pass `--allow-overwrite`.

## Quick Start

### Install via Scoop (Windows)
```powershell
scoop bucket add northstarprime https://github.com/andrewwhitecog-tech/scoop-northstarprime
scoop install northstarprime/nsp-safe-archive
```

### Common Commands
```bash
# 1. Copy-archive a folder with SHA-256 verification + standalone undo_restore.py
safe-archive pack ./family_photos_2025 --out ./archives/family_photos_2025_verified --note "Annual photo archive"

# 2. Check for bit-rot or tampering anytime later (returns exit code 2 on any mismatch)
safe-archive verify ./archives/family_photos_2025_verified

# 3. Restore losslessly via CLI or via the archive's own bundled script
safe-archive restore ./archives/family_photos_2025_verified --to ./restored_photos
python ./archives/family_photos_2025_verified/undo_restore.py --to ./restored_photos
```

## License

MIT — free to use, share, fork, and bundle everywhere.
