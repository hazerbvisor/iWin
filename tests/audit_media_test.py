"""Host-only audit regression checks, using exclusively synthetic fixtures."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
from container_test import ROOT, WIMLIB, WINPAD, ISO_VIEW, sha, udf

TOOL = ROOT / "scripts/audit-media.py"
MODULES = ROOT / "fixtures/modules"


@unittest.skipUnless(WINPAD, "set WINPAD_BIN to a local WinPad with inventory-needs")
class AuditTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.tree = self.base / "volume"
        self.windows = self.tree / "Windows"
        self.system = self.windows / "System32"
        self.system.mkdir(parents=True)
        self.scratch = self.base / "scratch"
        self.scratch.mkdir()
        shutil.copyfile(MODULES / "client.exe", self.windows / "CLIENT.EXE")
        shutil.copyfile(MODULES / "wp-core.dll", self.system / "WP-Core.dll")
        shutil.copyfile(MODULES / "wp-forward.dll", self.system / "wp-forward.dll")
        shutil.copyfile(ROOT / "fixtures/sample.apiset", self.system / "apisetschema.dll")
        (self.system / "unrelated.dll").write_bytes(b"unselected")

    def audit(self, source, *extra, code=0, winpad=None):
        command = [sys.executable, TOOL, str(source), "--entry", "CLIENT.EXE",
                   "--winpad", winpad or WINPAD, *extra]
        proc = subprocess.run(command, capture_output=True, text=True, timeout=30,
                              env=dict(os.environ, TMPDIR=str(self.scratch)))
        self.assertEqual(proc.returncode, code, (proc.stdout, proc.stderr))
        self.assertNotIn("Traceback", proc.stderr)
        self.assertFalse(list(self.scratch.iterdir()), "temporary staged files survived audit")
        return proc

    def complete(self, source, *extra):
        proc = self.audit(source, *extra)
        self.assertIn("Static dependency inventory (no execution)", proc.stdout)
        self.assertIn("Modules inspected: 3", proc.stdout)
        self.assertIn("Issues: 0", proc.stdout)
        self.assertIn("Staged 4 selected files", proc.stdout)
        self.assertNotIn("unrelated.dll", proc.stdout)
        self.assertNotIn("Guest stdout", proc.stdout)
        self.assertIn("wp-core [wp-core.dll]!Compute: Export", proc.stdout)
        return proc.stdout

    def test_tree_roundtrip(self):
        report = self.complete(self.tree)
        digest = report.splitlines()[0].rsplit(" ", 1)[-1]
        self.complete(self.tree, "--sha256", digest)
        self.audit(self.tree, "--sha256", "0" * 64, code=1)
        self.assertTrue((self.system / "unrelated.dll").is_file())

    def test_eager_cli_scope(self):
        report = self.complete(self.tree, "--eager-only")
        self.assertIn("Scope: eager imports only", report)

    def test_missing_dependency(self):
        (self.system / "WP-Core.dll").unlink()
        report = self.audit(self.tree, code=2).stdout
        self.assertIn("Unavailable: wp-core.dll", report)
        self.assertIn("MissingModule", report)
        self.assertIn("Static dependency inventory (no execution)", report)

    def test_no_schema(self):
        (self.system / "apisetschema.dll").unlink()
        report = self.audit(self.tree, code=2).stdout
        self.assertIn("Unavailable: apisetschema.dll", report)
        self.assertIn("UnresolvedContract", report)

    def test_lookup_cap(self):
        report = self.audit(self.tree, "--max-dlls", "1", code=2).stdout
        self.assertIn("DLL attempt budget reached", report)
        self.assertIn("DLL attempts 1/1", report)
        self.audit(self.tree, "--max-dlls", "129", code=1)
        self.complete(self.tree, "--max-dlls", "128")

    def test_reject_paths_and_bad_index(self):
        self.audit(self.tree, "--entry", "../client.exe", code=1)
        self.audit(self.tree, "--index", "1", code=1)
        link = self.base / "link"
        link.symlink_to(self.tree)
        self.audit(link, code=1)
        (self.system / "wp-core.dll").symlink_to(self.system / "WP-Core.dll")
        self.audit(self.tree, code=1)

    def test_reject_untrusted_names(self):
        # A fake trusted-local CLI models a corrupt inventory-needs output.
        # The Python audit must never treat it as a filesystem path.
        fake = self.base / "fake-winpad"
        fake.write_text("#!/bin/sh\nprintf '%s\\n' '../outside.dll'\n")
        fake.chmod(0o700)
        self.audit(self.tree, winpad=str(fake), code=1)

    def test_reject_oversize_entry(self):
        with (self.windows / "CLIENT.EXE").open("wb") as out:
            out.truncate((32 << 20) + 1)
        self.audit(self.tree, code=1)

    def test_oversize_optional_module_is_partial_not_fatal(self):
        with (self.system / "WP-Core.dll").open("wb") as out:
            out.truncate((32 << 20) + 1)
        report = self.audit(self.tree, code=2).stdout
        self.assertIn("Not staged (file or cumulative byte budget): wp-core.dll", report)
        self.assertIn("MissingModule", report)
        self.assertIn("Static dependency inventory", report)

    def capture(self, solid=False):
        image = self.base / ("test.esd" if solid else "test.wim")
        subprocess.run([WIMLIB, "capture", self.tree, image, "Test", "--threads=1",
                        "--solid" if solid else "--compress=none"],
                       check=True, timeout=30, stdout=subprocess.DEVNULL)
        return image

    @unittest.skipUnless(WIMLIB, "install wimlib-imagex for WIM tests")
    def test_wim(self):
        image = self.capture()
        self.complete(image, "--index", "1", "--sha256", sha(image))
        self.audit(image, "--index", "1", "--sha256", "0" * 64, code=1)
        self.audit(image, "--index", "2", code=1)
        self.audit(image, code=1)

    @unittest.skipUnless(WIMLIB, "install wimlib-imagex for ESD tests")
    def test_esd(self):
        self.complete(self.capture(solid=True), "--index", "1")

    @unittest.skipUnless(WIMLIB, "install wimlib-imagex for unavailable WIM DLL tests")
    def test_missing_wim_dependency(self):
        (self.system / "WP-Core.dll").unlink()
        report = self.audit(self.capture(), "--index", "1", code=2).stdout
        self.assertIn("Unavailable: wp-core.dll", report)
        self.assertIn("MissingModule", report)

    @unittest.skipUnless(WIMLIB, "install wimlib-imagex for ISO tests")
    def test_iso(self):
        image = self.base / "test.iso"
        image.write_bytes(udf(self.capture().read_bytes()))
        self.complete(image, "--index", "1", "--sha256", sha(image))

    @unittest.skipUnless(WIMLIB and ISO_VIEW, "set ISO_VIEW_BIN for no-copy audit")
    def test_iso_view(self):
        iso = self.base / "view.iso"
        iso.write_bytes(udf(self.capture(solid=True).read_bytes(), fragmented=True))
        original = sha(iso)
        result = self.complete(iso, "--index", "1", "--iso-view", ISO_VIEW, "--sha256", original)
        self.assertIn("no duplicate archive", result)
        self.assertEqual(sha(iso), original)

    @unittest.skipUnless(WIMLIB and ISO_VIEW, "set ISO_VIEW_BIN for missing optional DLL audit")
    def test_iso_view_missing(self):
        (self.system / "WP-Core.dll").unlink()
        iso = self.base / "view.iso"
        iso.write_bytes(udf(self.capture().read_bytes(), fragmented=True))
        result = self.audit(iso, "--index", "1", "--iso-view", ISO_VIEW, code=2).stdout
        self.assertIn("Unavailable: wp-core.dll", result)



if __name__ == "__main__":
    unittest.main(verbosity=2)
