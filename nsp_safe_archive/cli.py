"""Command-line interface for nsp-safe-archive."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .core import pack_archive, restore_archive, verify_archive


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nsp-safe-archive",
        description=(
            "SHA-256 verified, symlink-safe, zero-overwrite lossless folder & photo archiver "
            "that bundles a standalone undo_restore.py inside every archive."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_pack = sub.add_parser("pack", help="Create a SHA-256 verified archive bundle.")
    p_pack.add_argument("source", type=Path, help="Source file or folder to archive.")
    p_pack.add_argument("--out", required=True, type=Path, help="New destination directory for the archive bundle.")
    p_pack.add_argument("--move", action="store_true", help="Remove source files ONLY after 100%% post-write SHA-256 verification.")
    p_pack.add_argument("--note", default="", help="Optional human-readable archive summary note.")
    p_pack.add_argument("--json", action="store_true", help="Print JSON receipt to stdout.")

    p_ver = sub.add_parser("verify", help="Verify an archive bundle against its SHA-256 manifest (bit-rot check).")
    p_ver.add_argument("archive", type=Path, help="Path to archive bundle directory.")
    p_ver.add_argument("--json", action="store_true", help="Print JSON result to stdout.")

    p_res = sub.add_parser("restore", help="Verify and losslessly restore an archive bundle.")
    p_res.add_argument("archive", type=Path, help="Path to archive bundle directory.")
    p_res.add_argument("--to", required=True, type=Path, help="Destination directory for restored files.")
    p_res.add_argument("--allow-overwrite", action="store_true", help="Allow overwriting existing files in destination.")
    p_res.add_argument("--json", action="store_true", help="Print JSON receipt to stdout.")

    return parser


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    args = _build_parser().parse_args(argv)

    try:
        if args.command == "pack":
            rep = pack_archive(args.source, args.out, move=args.move, summary_note=args.note)
            if args.json:
                print(json.dumps(rep, indent=2))
            else:
                print(
                    f"ARCHIVE VERIFIED OK: {rep['file_count']} files ({rep['total_bytes']} B) "
                    f"-> {rep['archive_name']} [mode={rep['mode']}, undo={rep['undo_script']}]"
                )
            return 0

        if args.command == "verify":
            rep = verify_archive(args.archive)
            if args.json:
                print(json.dumps(rep, indent=2))
            elif rep["verified"]:
                print(f"VERIFIED OK: {rep['file_count']} files match SHA-256 in {rep['archive_name']}")
            else:
                print(f"VERIFICATION FAILED ({len(rep['errors'])} errors):", file=sys.stderr)
                for err in rep["errors"][:30]:
                    print(f"  - {err}", file=sys.stderr)
            return 0 if rep["verified"] else 2

        if args.command == "restore":
            rep = restore_archive(args.archive, args.to, allow_overwrite=args.allow_overwrite)
            if args.json:
                print(json.dumps(rep, indent=2))
            else:
                print(f"RESTORED OK: {rep['restored_files']} verified files -> {rep['dest_name']}")
            return 0
    except (FileNotFoundError, FileExistsError, ValueError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
