"""Exercise the public importer with private temporary inputs and no network."""
import binascii
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "scripts/container.py"
WIMLIB = shutil.which("wimlib-imagex")
WINPAD = os.environ.get("WINPAD_BIN")
ISO_VIEW = os.environ.get("ISO_VIEW_BIN")
MODULES = ROOT / "fixtures/modules"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def udf(wim, fragmented=False):
    """Synthetic UDF descriptors wrapping one WIM, matching the reader's supported subset."""
    blocks = 8 + (len(wim) + 2047) // 2048 + (8 if fragmented else 0)
    data = bytearray((270 + blocks) * 2048)

    def descriptor(block, tag, numbers=None, extra=None):
        view = memoryview(data)[block * 2048:][:2048]
        for pos, value in (numbers or {}).items():
            struct.pack_into("<I", view, pos, value)
        for pos, value in (extra or {}).items():
            view[pos:pos + len(value)] = value
        struct.pack_into("<HH", view, 0, tag, 2)
        struct.pack_into("<HH", view, 8, binascii.crc_hqx(view[16:], 0), 2032)
        view[4] = sum(view[:16]) % 256

    descriptor(256, 2, {16: 6144, 20: 257})
    descriptor(257, 5, {188: 270, 192: blocks})
    descriptor(258, 6, {212: 2048, 248: 2048, 264: 6, 268: 1}, {440: b"\x01\x06"})
    descriptor(259, 8)
    descriptor(270, 256, {400: 2048, 404: 1})
    for i, text in enumerate((b"\x08sources", b"\x08install.wim"), 1):
        item = bytearray((38 + len(text) + 3) & ~3)
        item[19] = len(text)
        struct.pack_into("<II", item, 20, 2048, i + 1)
        item[38:38 + len(text)] = text
        struct.pack_into("<HH", item, 0, 257, 2)
        struct.pack_into("<HH", item, 8, binascii.crc_hqx(item[16:], 0), len(item) - 16)
        item[4] = sum(item[:16]) % 256
        descriptor(270 + i, 261, {56: len(item), 172: len(item)}, {27: b"\x04", 34: b"\x03", 176: item})
    if fragmented:
        split = min(2048, len(wim) // 2)
        # Deliberately place the later logical range earlier on disk.
        descriptor(273, 261, {56: len(wim), 172: 16, 176: split, 180: blocks - 2,
                              184: len(wim) - split, 188: 8}, {27: b"\x05"})
        start = (270 + blocks - 2) * 2048
        data[start:start + split] = wim[:split]
        data[278 * 2048:278 * 2048 + len(wim) - split] = wim[split:]
    else:
        descriptor(273, 261, {56: len(wim), 172: 8, 176: len(wim), 180: 8}, {27: b"\x05"})
        data[278 * 2048:278 * 2048 + len(wim)] = wim
    return data


class ImportTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.tree = self.base / "Root volume"
        self.windows = self.tree / "Windows"
        self.system = self.windows / "System32"
        self.system.mkdir(parents=True)
        self.entry = self.windows / "explorer.exe"
        self.entry.write_bytes(b"original placeholder")
        self.library = self.system / "Mixed.Case.DLL"
        self.library.write_bytes(b"hello")
        (self.system / "other.dll").write_bytes(b"unselected")
        self.out = self.base / "New container"
        self.manifest = self.out / "manifest.json"

    def cli(self, *args, ok=True):
        proc = subprocess.run([sys.executable, TOOL, *args], capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode == 0, ok, (args, proc.stdout, proc.stderr))
        self.assertNotIn("Traceback", proc.stderr)
        return proc.stdout

    def test_tree(self):
        self.cli("import", self.tree, self.out, "--dll", "mixed.case.dll")
        self.assertEqual({p.name for p in self.out.iterdir()}, {"explorer.exe", "mixed.case.dll", "manifest.json"})
        self.assertEqual(self.out.stat().st_mode & 0o777, 0o700)
        for path in self.out.iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        manifest = json.loads(self.manifest.read_text())
        self.assertEqual(manifest["source"]["scope"], "selected-files")
        self.assertIsNone(manifest["source"]["index"])
        self.assertEqual(sha(self.library), manifest["files"][1]["sha256"])
        self.cli("verify", self.out, "--manifest-sha256", sha(self.manifest))
        self.cli("verify", self.out, "--manifest-sha256", "0" * 64, ok=False)
        self.cli("import", self.tree, self.base / "copy", "--dll", "MIXED.CASE.DLL",
                 "--sha256", manifest["source"]["sha256"])
        self.cli("import", self.tree, self.out, ok=False)
        self.assertEqual(sha(self.entry), sha(self.out / self.entry.name))

    def test_reject_invalid_selection(self):
        for args in [["--entry", "../other.exe"], ["--entry", "other.dll"], ["--dll", "*.dll"],
                     ["--dll", "aux.dll"], ["--dll", "a\\b.dll"], ["--dll", "x.dll:stream"],
                     ["--dll", "x.dll", "--dll", "X.dll"], ["--dll", "foo.dll"], ["--index", "0"],
                     ["--sha256", "0" * 64], ["--sha256", "bad"]]:
            self.cli("import", self.tree, self.out, *args, ok=False)
            self.assertFalse(self.out.exists())

    def test_reject_links(self):
        self.entry.unlink()
        self.entry.symlink_to(self.library)
        self.cli("import", self.tree, self.out, ok=False)
        self.assertFalse(self.out.exists())
        self.entry.unlink()
        self.entry.write_bytes(b"data")
        self.out.symlink_to(self.tree)
        self.cli("import", self.tree, self.out, ok=False)
        self.assertFalse(self.manifest.exists())
        self.out.unlink()
        self.system.rename(self.tree / "Real")
        self.system.symlink_to(self.tree / "Real")
        self.cli("import", self.tree, self.out, "--dll", self.library.name, ok=False)
        self.assertFalse(self.out.exists())

    def test_reject_ambiguous_tree(self):
        (self.windows / "EXPLORER.EXE").write_bytes(b"ambiguous")
        self.cli("import", self.tree, self.out, ok=False)
        self.assertFalse(self.out.exists())

    def test_reject_non_regular_or_empty_file(self):
        self.entry.write_bytes(b"")
        self.cli("import", self.tree, self.out, ok=False)
        self.assertFalse(self.out.exists())
        self.entry.unlink()
        os.mkfifo(self.entry)
        self.cli("import", self.tree, self.out, ok=False)
        self.assertFalse(self.out.exists())

    def test_reject_duplicate_manifest_keys(self):
        self.cli("import", self.tree, self.out)
        raw = self.manifest.read_text()
        self.manifest.write_text(raw.replace('"format":', '"format": "unexpected", "format":', 1))
        self.cli("verify", self.out, ok=False)

    def test_reject_oversize(self):
        with self.entry.open("wb") as f:
            f.truncate((32 << 20) + 1)
        self.cli("import", self.tree, self.out, ok=False)
        self.assertFalse(self.out.exists())

    def test_reject_tampering(self):
        self.cli("import", self.tree, self.out)
        extra = self.out / "extra.dll"
        extra.write_bytes(b"extra")
        self.cli("verify", self.out, ok=False)
        extra.unlink()
        exe = self.out / "explorer.exe"
        exe.write_bytes(b"modified")
        self.cli("verify", self.out, ok=False)
        exe.unlink()
        exe.symlink_to(self.entry)
        self.cli("verify", self.out, ok=False)
        record = json.loads(self.manifest.read_text())
        record["files"][0]["name"] = "../outside.exe"
        self.manifest.write_text(json.dumps(record))
        self.cli("verify", self.out, ok=False)

    def capture(self, solid=False):
        archive = self.base / ("test.esd" if solid else "test.wim")
        args = ["--solid"] if solid else ["--compress=none"]
        subprocess.run([WIMLIB, "capture", self.tree, archive, "Test", "--threads=1", *args],
                       check=True, timeout=30, stdout=subprocess.DEVNULL)
        return archive

    @unittest.skipUnless(WIMLIB, "install wimlib-imagex for WIM checks")
    def test_wim(self):
        image = self.capture()
        self.cli("import", image, self.out, "--index", "2", ok=False)
        self.cli("import", image, self.out, "--index", "1", "--dll", "missing.dll", ok=False)
        self.assertFalse(self.out.exists())
        self.cli("import", image, self.out, "--index", "1", "--sha256", "0" * 64, ok=False)
        self.cli("import", image, self.out, "--index", "1", "--sha256", sha(image), "--dll", "mixed.case.dll")
        self.cli("verify", self.out)
        record = json.loads(self.manifest.read_text())
        self.assertEqual(record["source"]["sha256"], sha(image))
        self.assertTrue(record["source"]["compared"])
        self.assertEqual(record["source"]["index"], 1)
        self.assertEqual(sha(self.library), sha(self.out / "mixed.case.dll"))

    @unittest.skipUnless(WIMLIB, "install wimlib-imagex for reparse point checks")
    def test_wim_link(self):
        self.entry.unlink()
        self.entry.symlink_to("System32/other.dll")
        image = self.capture()
        self.cli("import", image, self.out, "--index", "1", ok=False)
        self.assertFalse(self.out.exists())

    @unittest.skipUnless(WIMLIB, "install wimlib-imagex for directory checks")
    def test_wim_directory(self):
        self.entry.unlink()
        self.entry.mkdir()
        (self.entry / "child.dll").write_bytes(b"not the entry executable")
        image = self.capture()
        self.cli("import", image, self.out, "--index", "1", ok=False)
        self.assertFalse(self.out.exists())

    @unittest.skipUnless(WIMLIB, "install wimlib-imagex for ESD checks")
    def test_solid_image(self):
        image = self.capture(solid=True)
        self.cli("import", image, self.out, "--index", "1")
        self.assertEqual(sha(self.entry), sha(self.out / "explorer.exe"))

    @unittest.skipUnless(WIMLIB and WINPAD, "set WINPAD_BIN and install wimlib-imagex for ISO checks")
    def test_iso(self):
        iso = self.base / "test.iso"
        iso.write_bytes(udf(self.capture().read_bytes()))
        self.cli("import", iso, self.out, "--index", "1", "--winpad", WINPAD, "--sha256", sha(iso))
        self.cli("verify", self.out)
        self.assertEqual(sha(self.entry), sha(self.out / "explorer.exe"))
        self.assertEqual(json.loads(self.manifest.read_text())["source"]["kind"], "iso")

    @unittest.skipUnless(WIMLIB and WINPAD and ISO_VIEW, "set ISO_VIEW_BIN for no-copy archive tests")
    def test_iso_view(self):
        for solid in (False, True):
            with self.subTest(solid=solid):
                iso = self.base / f"fragmented-{solid}.iso"
                iso.write_bytes(udf(self.capture(solid=solid).read_bytes(), fragmented=True))
                original = sha(iso)
                out = self.base / f"view-{solid}"
                self.cli("import", iso, out, "--index", "1", "--winpad", WINPAD,
                         "--iso-view", ISO_VIEW, "--sha256", original, "--dll", "mixed.case.dll")
                self.cli("verify", out)
                self.assertEqual(sha(self.entry), sha(out / "explorer.exe"))
                self.assertEqual(sha(self.library), sha(out / "mixed.case.dll"))
                self.assertEqual(sha(iso), original)
                self.cli("import", iso, self.base / f"missing-{solid}", "--index", "2",
                         "--winpad", WINPAD, "--iso-view", ISO_VIEW, ok=False)

    @unittest.skipUnless(WIMLIB and WINPAD and ISO_VIEW, "set ISO_VIEW_BIN for helper rejection tests")
    def test_iso_view_reject_map(self):
        iso = self.base / "view.iso"
        iso.write_bytes(udf(self.capture().read_bytes(), fragmented=True))
        original = sha(iso)
        result = subprocess.run([WINPAD, "iso-extents", iso], check=True, capture_output=True, text=True)
        ranges = result.stdout.splitlines()
        self.assertEqual(len(ranges), 2)
        for member, r in (("Windows/explorer.exe", ranges + ranges[:1]),
                          ("Windows/explorer.exe", ["0:1", "999999999999:1"]),
                          ("Windows/../explorer.exe", ranges),
                          ("Windows/System32/mixed.case.dll", ["0:0"])):
            proc = subprocess.run([ISO_VIEW, iso, "1", member, *r], capture_output=True, timeout=5)
            self.assertNotEqual(proc.returncode, 0)
            self.assertEqual(proc.stdout, b"")
        self.assertEqual(sha(iso), original)

    @unittest.skipUnless(WIMLIB and WINPAD, "set WINPAD_BIN and install wimlib-imagex for unwrap checks")
    def test_unwrap(self):
        image = self.capture()
        iso = self.base / "test.iso"
        iso.write_bytes(udf(image.read_bytes()))
        destination = self.base / "embedded.wim"
        command = [WINPAD, "unwrap", str(iso), str(destination)]
        subprocess.run(command, check=True, timeout=20, capture_output=True)
        self.assertEqual(sha(image), sha(destination))
        self.assertEqual(destination.stat().st_mode & 0o777, 0o600)
        self.assertNotEqual(subprocess.run(command, timeout=20, capture_output=True).returncode, 0)
        self.assertEqual(sha(image), sha(destination))
        corrupt = self.base / "bad.iso"
        corrupt.write_bytes(b"not an ISO")
        rejected = self.base / "rejected.wim"
        self.assertNotEqual(subprocess.run([WINPAD, "unwrap", str(corrupt), str(rejected)],
                                           timeout=20, capture_output=True).returncode, 0)
        self.assertFalse(rejected.exists())

    @unittest.skipUnless((MODULES / "client.exe").is_file(), "build module fixtures first")
    def test_original_modules(self):
        shutil.copyfile(MODULES / "client.exe", self.windows / "client.exe")
        for dll in ("wp-core.dll", "wp-forward.dll"):
            shutil.copyfile(MODULES / dll, self.system / dll)
        shutil.copyfile(ROOT / "fixtures/sample.apiset", self.system / "apisetschema.dll")
        source = self.capture() if WIMLIB else self.tree
        extra = ["--index", "1"] if WIMLIB else []
        self.cli("import", source, self.out, "--entry", "CLIENT.EXE", "--dll", "wp-core.dll",
                 "--dll", "wp-forward.dll", "--dll", "apisetschema.dll", *extra)
        self.cli("verify", self.out)
        self.assertEqual(sha(MODULES / "client.exe"), sha(self.out / "client.exe"))
        self.assertFalse((self.out / "explorer.exe").exists())
        if WINPAD:
            linked = subprocess.run([WINPAD, "link", self.out / "client.exe"], check=True, timeout=20,
                                    capture_output=True, text=True)
            self.assertIn("Guest DLL returned 42.", linked.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
