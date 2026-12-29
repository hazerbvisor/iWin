#!/usr/bin/env python3
"""Stage a small, explicit Windows module set on a private POSIX host."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import stat
import subprocess
import sys
import tempfile
import time

MIB = 1 << 20
MAX_MEDIA = 16 * 1024 * MIB
MAX_FILE = 32 * MIB
MAX_TOTAL = 256 * MIB
MAX_DLLS = 32
MAX_EXTENTS = 256

FORMAT = "winpad-modules-v1"
SYSTEM32 = "Windows/System32/"
MODULE = re.compile(r"[a-z0-9_][a-z0-9_.-]{0,119}\.(?:dll|exe)", re.ASCII)
RESERVED = re.compile(r"con|prn|aux|nul|(?:com|lpt)[0-9]")


class MissingMember(ValueError):
    """WIM reports a literal requested member is absent."""


class SizeLimit(ValueError):
    """A selected member cannot fit in the bounded staged-data budget."""


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(value):
    require(isinstance(value, str) and re.fullmatch(r"[a-fA-F0-9]{64}", value), "invalid SHA-256")
    return value.lower()


def filename(entry, extension):
    require(isinstance(entry, str) and entry.isascii(), f"expected ASCII {extension} filename")
    name = entry.lower()
    require(MODULE.fullmatch(name) and name.endswith(extension) and ".." not in name and
            not RESERVED.fullmatch(name.split(".")[0]), f"invalid {extension} filename: {entry!r}")
    return name


def members(exe, dlls):
    require(len(dlls) <= MAX_DLLS, f"select at most {MAX_DLLS} DLLs")
    names = set()
    for entry in dlls:
        name = filename(entry, ".dll")
        require(name not in names, f"duplicate DLL: {name}")
        names.add(name)
    return ["Windows/" + filename(exe, ".exe")] + [SYSTEM32 + name for name in sorted(names)]


def checked_path(path):
    """Disallow symlinks in user-selected paths, including intermediate links."""
    path = Path(path).absolute()
    for part in (*reversed(path.parents), path):
        require(not part.is_symlink(), f"symlink rejected: {part}")
    return path


def tree_child(parent, name):
    matches = []
    with os.scandir(parent) as entries:
        for count, item in enumerate(entries, 1):
            require(count <= 65536, "directory entry limit exceeded")
            if item.name.isascii() and item.name.lower() == name.lower():
                matches.append(Path(item.path))
    require(len(matches) == 1, f"missing or ambiguous tree entry: {name}")
    require(not matches[0].is_symlink(), f"symlink rejected: {name}")
    return matches[0]


def open_regular(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_size > 0,
                f"expected nonempty regular file: {path}")
        if info.st_size > limit:
            raise SizeLimit(f"file exceeds {limit} byte limit")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def create_file(path):
    return os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb")


def blocks(reader):
    while data := reader.read(MIB):
        yield data


def copy_hash(chunks, limit, output=None):
    sha = hashlib.sha256()
    count = 0
    for data in chunks:
        count += len(data)
        if count > limit:
            raise SizeLimit("selected data exceeds size budget")
        if output is not None:
            output.write(data)
        sha.update(data)
    require(count, "empty file")
    return count, sha.hexdigest()


def file_hash(path, limit):
    with open_regular(path, limit) as reader:
        return copy_hash(blocks(reader), limit)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate manifest key: {key}")
        result[key] = value
    return result


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("ascii")


def tree_hash(records):
    # Hash just the selected paths, byte lengths and content hashes.
    return hashlib.sha256(canonical(records)).hexdigest()


def iso_extents(winpad, source):
    """Get bounded absolute ranges from the local WinPad UDF parser."""
    proc = subprocess.run([winpad, "iso-extents", str(source)], check=True,
                          timeout=60, stdout=subprocess.PIPE, stdin=subprocess.DEVNULL)
    require(len(proc.stdout) <= 16384, "UDF extent map exceeds output limit")
    ranges = proc.stdout.decode("ascii").splitlines()
    media_size = source.stat().st_size
    require(1 <= len(ranges) <= MAX_EXTENTS and 0 < media_size <= MAX_MEDIA,
            "invalid UDF extent count or source size")
    physical = []
    total = 0
    for item in ranges:
        require(re.fullmatch(r"[0-9]{1,11}:[0-9]{1,11}", item), "invalid UDF extent format")
        start, size = map(int, item.split(":"))
        require(0 < size <= media_size - start, "UDF extent outside source")
        physical.append((start, start + size))
        total += size
    physical.sort()
    require(208 <= total <= media_size and
            all(a[1] <= b[0] for a, b in zip(physical, physical[1:])), "invalid UDF extent geometry")
    return ranges


def extract(archive, index, member, output, limit, view=None):
    """One literal regular file on stdout. No archive path reaches the host filesystem."""
    if view is None:
        command = ["wimlib-imagex", "extract", str(archive), str(index), "/" + member,
                   "--no-globs", "--to-stdout"]
    else:
        helper, extents = view
        command = [helper, str(archive), str(index), member, *extents]
    env = dict(os.environ, WIMLIB_IMAGEX_IGNORE_CASE="1")
    deadline = time.monotonic() + 300
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, env=env) as proc:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)

                def stream():
                    while True:
                        left = deadline - time.monotonic()
                        require(left > 0 and selector.select(left), f"timeout extracting {member}")
                        data = os.read(proc.stdout.fileno(), MIB)
                        if not data:
                            break
                        yield data
                    code = proc.wait(timeout=max(0, deadline - time.monotonic()))
                    if code == 49:  # WIMLIB_ERR_PATH_DOES_NOT_EXIST
                        raise MissingMember(f"missing WIM member: {member} in image {index}")
                    require(code == 0, f"wimlib extraction failed for {member} in image {index} ({code})")

                return copy_hash(stream(), limit, output)
        finally:
            if proc.poll() is None:
                proc.kill()


def record(member, length_hash):
    size, sha = length_hash
    return {"path": member, "name": member.split("/")[-1], "size": size, "sha256": sha}


def stage_files(root, source, kind, index, selection, view=None):
    records = []
    remaining = MAX_TOTAL
    if kind == "tree":
        windows = tree_child(source, "Windows")
        system = tree_child(windows, "System32") if len(selection) > 1 else None
    for member in selection:
        name = member.split("/")[-1]
        limit = min(remaining, MAX_FILE)
        with create_file(root / name) as output:
            if kind == "tree":
                path = tree_child(windows if member == selection[0] else system, name)
                with open_regular(path, limit) as reader:
                    result = copy_hash(blocks(reader), limit, output)
            else:
                result = extract(source, index, member, output, limit, view)
        remaining -= result[0]
        records.append(record(member, result))
    return records


def check_digest(actual, expected):
    if expected is not None:
        require(digest(expected) == actual, "source SHA-256 mismatch")


def import_modules(args):
    source = checked_path(args.source)
    output = checked_path(args.output)
    require(output.parent.is_dir(), "output parent must exist")
    require(not output.exists(), "output already exists")
    selection = members(args.entry, args.dll)
    kind = "tree" if source.is_dir() else source.suffix.lower().lstrip(".")
    require(kind in ("tree", "wim", "esd", "iso"), "expected a tree, WIM, ESD or ISO")
    index = args.index
    require(args.iso_view is None or kind == "iso", "--iso-view applies only to ISO files")
    if args.sha256 is not None:
        digest(args.sha256)
    if kind == "tree":
        require(index is None, "a pre-extracted tree has no image index")
        require(not output.resolve().is_relative_to(source.resolve()), "output must be outside the input tree")
    else:
        require(index is not None and 1 <= index <= 128, "select --index 1 through 128 for an image")
        before = source.stat()
        _, sha = file_hash(source, MAX_MEDIA)
        check_digest(sha, args.sha256)
        require(args.iso_view is not None or shutil.which("wimlib-imagex"), "wimlib-imagex is required on PATH")
    output.mkdir(mode=0o700)
    try:
        if args.iso_view is not None:
            ranges = iso_extents(args.winpad, source)
            records = stage_files(output, source, kind, index, selection, (args.iso_view, ranges))
        elif kind == "iso":
            with tempfile.TemporaryDirectory(dir=output) as temp:
                archive = Path(temp) / "install.wim"
                subprocess.run([args.winpad, "unwrap", str(source), str(archive)],
                               check=True, timeout=900, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
                with open_regular(archive, MAX_MEDIA):
                    pass
                records = stage_files(output, archive, kind, index, selection)
        else:
            records = stage_files(output, source, kind, index, selection)
        if kind == "tree":
            sha = tree_hash(records)
            check_digest(sha, args.sha256)
        else:
            after = source.stat()
            require((before.st_dev, before.st_ino, before.st_size, before.st_ctime_ns) ==
                    (after.st_dev, after.st_ino, after.st_size, after.st_ctime_ns),
                    "source changed during import")
        provenance = {"kind": kind, "index": index, "sha256": sha,
                      "scope": "selected-files" if kind == "tree" else "source-file",
                      "compared": args.sha256 is not None}
        manifest = {"format": FORMAT, "source": provenance, "files": records}
        with create_file(output / "manifest.json") as stream:
            stream.write((json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("ascii"))
        verify(output)
    except BaseException:
        shutil.rmtree(output)
        raise


def verify(output, expected=None):
    output = checked_path(output)
    require(output.is_dir() and not output.stat().st_mode & 0o077, "expected a private directory")
    with open_regular(output / "manifest.json", 64 * 1024) as stream:
        raw = stream.read(65537)
    require(len(raw) <= 65536, "manifest too large")
    identity = hashlib.sha256(raw).hexdigest()
    if expected is not None:
        require(digest(expected) == identity, "manifest SHA-256 mismatch")
    manifest = json.loads(raw, object_pairs_hook=unique_object)
    require(isinstance(manifest, dict) and manifest.get("format") == FORMAT, "unknown manifest")
    source, records = manifest.get("source"), manifest.get("files")
    require(isinstance(source, dict) and isinstance(records, list) and 1 <= len(records) <= MAX_DLLS + 1
            and all(isinstance(f, dict) for f in records), "invalid manifest")
    kind, index = source.get("kind"), source.get("index")
    tree = kind == "tree"
    require(kind in ("tree", "wim", "esd", "iso") and
            (index is None if tree else type(index) is int and 1 <= index <= 128) and
            source.get("scope") == ("selected-files" if tree else "source-file") and
            type(source.get("compared")) is bool, "invalid source record")
    source_hash = digest(source.get("sha256"))
    selection = members(records[0].get("name"), [row.get("name") for row in records[1:]])
    names = {member.split("/")[-1] for member in selection} | {"manifest.json"}
    with os.scandir(output) as entries:
        for item in entries:
            require(item.name in names and item.is_file(follow_symlinks=False) and
                    not item.stat(follow_symlinks=False).st_mode & 0o077, "unexpected or non-private file")
    remaining = MAX_TOTAL
    for member, row in zip(selection, records):
        path = output / member.split("/")[-1]
        actual = record(member, file_hash(path, min(MAX_FILE, remaining)))
        require(type(row.get("size")) is int and actual == row, f"file verification failed: {member}")
        remaining -= actual["size"]
    if tree:
        require(source_hash == tree_hash(records), "selected-files hash mismatch")
    comparison = "compared at import" if source["compared"] else "recorded only"
    print(f"Verified {len(records)} modules against manifest. Source {kind}, image index {index or 'n/a'}.")
    print(f"Source SHA-256 ({comparison}) {source_hash}")
    print(f"Manifest SHA-256 {identity}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    ingest = commands.add_parser("import", help="stage one EXE and named System32 DLLs", allow_abbrev=False)
    ingest.add_argument("source", help="Windows tree, WIM, ESD or ISO")
    ingest.add_argument("output", help="new private directory, preferably outside the repository")
    ingest.add_argument("--index", type=int, help="1-based image index, required except for trees")
    ingest.add_argument("--entry", default="explorer.exe", help="filename under Windows (default explorer.exe)")
    ingest.add_argument("--dll", action="append", default=[], metavar="FILE.dll", help="repeat for each System32 DLL")
    ingest.add_argument("--sha256", help="expected source SHA-256 or selected-files digest for a tree")
    ingest.add_argument("--winpad", default="winpad", help="WinPad CLI for ISO unwrap or range inspection")
    ingest.add_argument("--iso-view", help="optional local Linux read-only WIM view helper, avoids a duplicate archive")
    check = commands.add_parser("verify", help="recompute all staged hashes", allow_abbrev=False)
    check.add_argument("output")
    check.add_argument("--manifest-sha256", help="trusted manifest digest saved separately")
    args = parser.parse_args()
    try:
        if args.command == "import":
            import_modules(args)
        else:
            verify(args.output, args.manifest_sha256)
    except (ValueError, OSError, subprocess.SubprocessError, RecursionError) as exc:
        parser.exit(1, f"container: {exc}\n")


if __name__ == "__main__":
    main()
