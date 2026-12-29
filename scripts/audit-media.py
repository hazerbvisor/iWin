#!/usr/bin/env python3
"""Inspect dependencies from privately held installation media without execution."""
import argparse
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
import container as c

MAX_SECONDS = 900
MAX_NEEDS_BYTES = 128 * 1024
MAX_AUDIT_DLLS = 128
MAX_AUDIT_TOTAL = 512 * c.MIB
SCHEMA = "apisetschema.dll"


def optional_child(parent, name):
    """Literal case-insensitive tree lookup; absence is distinct from ambiguity."""
    paths = []
    with os.scandir(parent) as entries:
        for count, item in enumerate(entries, 1):
            c.require(count <= 65536, "directory entry limit exceeded")
            if item.name.isascii() and item.name.lower() == name:
                paths.append(Path(item.path))
    c.require(len(paths) <= 1, f"ambiguous tree entry: {name}")
    if paths:
        c.require(not paths[0].is_symlink(), f"symlink rejected: {name}")
        return paths[0]
    return None


def stamp(path):
    st = path.stat()
    return st.st_dev, st.st_ino, st.st_size, st.st_ctime_ns


def stage(root, source, kind, index, parent, member, remaining, optional=False, view=None):
    name = member.split("/")[-1]
    dest = root / name
    if kind == "tree":
        path = optional_child(parent, name) if parent else None
        if path is None and optional:
            return None
        c.require(path is not None, f"missing tree entry: {name}")
    else:
        path = None
    try:
        with c.create_file(dest) as output:
            limit = min(c.MAX_FILE, remaining)
            if kind == "tree":
                with c.open_regular(path, limit) as reader:
                    result = c.copy_hash(c.blocks(reader), limit, output)
            else:
                result = c.extract(source, index, member, output, limit, view)
        return c.record(member, result)
    except BaseException as exc:
        dest.unlink(missing_ok=True)
        # Only an explicit absent-path status is optional. Corrupt archives,
        # unsupported entries, read failures and timeouts terminate the audit.
        if optional and kind != "tree" and isinstance(exc, c.MissingMember):
            return None
        raise


def missing_names(command):
    proc = subprocess.run(command, stdout=subprocess.PIPE, stdin=subprocess.DEVNULL,
                          check=True, timeout=60)
    c.require(len(proc.stdout) <= MAX_NEEDS_BYTES, "inventory-needs output exceeded budget")
    names = []
    for line in proc.stdout.decode("ascii").splitlines():
        name = c.filename(line, ".dll")
        c.require(line == name and name not in names, "invalid or duplicate inventory-needs filename")
        names.append(name)
    return names


def audit(args):
    source = c.checked_path(args.source)
    kind = "tree" if source.is_dir() else source.suffix.lower().lstrip(".")
    c.require(kind in ("tree", "wim", "esd", "iso"), "expected a tree, WIM, ESD or ISO")
    c.require(args.iso_view is None or kind == "iso", "--iso-view applies only to ISO files")
    entry = c.filename(args.entry, ".exe")
    if args.sha256 is not None:
        c.digest(args.sha256)
    if kind == "tree":
        c.require(args.index is None, "a pre-extracted tree has no image index")
        windows = c.tree_child(source, "Windows")
        system = optional_child(windows, "system32")
    else:
        c.require(args.index is not None and 1 <= args.index <= 128, "select --index 1 through 128 for an image")
        c.require(args.iso_view is not None or shutil.which("wimlib-imagex"), "wimlib-imagex is required on PATH")
        before = stamp(source)
        _, source_hash = c.file_hash(source, c.MAX_MEDIA)
        c.check_digest(source_hash, args.sha256)
        windows = system = None

    with tempfile.TemporaryDirectory(prefix="winpad-audit-") as tmp:
        root = Path(tmp)
        c.require(not root.resolve().is_relative_to(source.resolve()),
                  "temporary directory must be outside the input tree")
        archive = source
        view = None
        if args.iso_view is not None:
            view = (args.iso_view, c.iso_extents(args.winpad, source))
        elif kind == "iso":
            archive = root / "embedded.wim"
            subprocess.run([args.winpad, "unwrap", str(source), str(archive)], check=True,
                           timeout=MAX_SECONDS, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
            with c.open_regular(archive, c.MAX_MEDIA):
                pass
        modules = root / "modules"
        modules.mkdir(mode=0o700)
        remaining = MAX_AUDIT_TOTAL
        entry_record = stage(modules, archive, kind, args.index, windows, "Windows/" + entry, remaining, view=view)
        remaining -= entry_record["size"]
        records = {}
        attempted = set()
        absent = set()
        too_large = set()

        def add(name):
            nonlocal remaining
            attempted.add(name)
            if remaining == 0:
                too_large.add(name)
                return
            try:
                item = stage(modules, archive, kind, args.index, system, c.SYSTEM32 + name,
                             remaining, optional=True, view=view)
            except c.SizeLimit:
                too_large.add(name)
                return
            if item is None:
                absent.add(name)
            else:
                records[name] = item
                remaining -= item["size"]

        add(SCHEMA)
        executable = str(modules / entry)
        needs_command = "inventory-needs-eager" if args.eager_only else "inventory-needs"
        report_command = "inventory-eager" if args.eager_only else "inventory"
        while True:
            needed = missing_names([args.winpad, needs_command, executable])
            fresh = [name for name in needed if name not in attempted]
            if not fresh or len(attempted) >= args.max_dlls:
                break
            for name in fresh[:args.max_dlls - len(attempted)]:
                add(name)

        if kind == "tree":
            source_hash = c.tree_hash([entry_record] + [records[n] for n in sorted(records)])
            c.check_digest(source_hash, args.sha256)
        else:
            c.require(stamp(source) == before, "source changed during audit")
        print(f"Media: {kind}, index {args.index or 'n/a'}; source SHA-256 ({'selected files' if kind == 'tree' else 'entire file'}): {source_hash}", flush=True)
        print(f"Staged {1 + len(records)} selected files ({MAX_AUDIT_TOTAL - remaining} bytes); DLL attempts {len(attempted)}/{args.max_dlls}.", flush=True)
        if view is not None:
            print("Read-only embedded WIM view: no duplicate archive created.", flush=True)
        if absent:
            print("Unavailable: " + ", ".join(sorted(absent)), flush=True)
        if too_large:
            print("Not staged (file or cumulative byte budget): " + ", ".join(sorted(too_large)), flush=True)
        capped = any(name not in attempted for name in needed)
        if capped:
            print("DLL attempt budget reached; remaining dependency names were not staged.", flush=True)
        proc = subprocess.run([args.winpad, report_command, executable],
                              timeout=60, stdin=subprocess.DEVNULL)
        c.require(proc.returncode in (0, 2), f"inventory failed ({proc.returncode})")
        return 2 if capped or too_large else proc.returncode


def timed_out(signum, frame):
    raise TimeoutError("audit exceeded 15-minute host time budget")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("source", help="Windows volume tree, WIM, ESD or supported ISO")
    parser.add_argument("--index", type=int, help="1-based image index for media")
    parser.add_argument("--entry", default="explorer.exe", help="filename under Windows")
    parser.add_argument("--sha256", help="trusted source digest (selected files for trees)")
    parser.add_argument("--max-dlls", type=int, default=c.MAX_DLLS,
                        help="limit DLL lookup attempts including API-set schema (1-128, default 32)")
    parser.add_argument("--winpad", default="winpad", help="local WinPad CLI")
    parser.add_argument("--eager-only", action="store_true",
                        help="follow ordinary import tables, report but do not follow delay-loaded imports")
    parser.add_argument("--iso-view", help="optional local Linux read-only WIM view helper, avoids duplication")
    args = parser.parse_args()
    try:
        c.require(1 <= args.max_dlls <= MAX_AUDIT_DLLS, "select 1-128 DLL attempts")
        signal.signal(signal.SIGALRM, timed_out)
        signal.alarm(MAX_SECONDS)
        return audit(args)
    except (ValueError, OSError, subprocess.SubprocessError, RecursionError) as exc:
        parser.exit(1, f"audit-media: {exc}\n")
    finally:
        signal.alarm(0)


if __name__ == "__main__":
    sys.exit(main())
