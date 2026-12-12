"""Exercise the public text check with local and explicit lists."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class DenylistTests(unittest.TestCase):
    def test_explicit_files_replace_workspace_discovery_and_each_must_have_terms(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".site-workspaces").write_text("example\n")
            (root / "example/.git").mkdir(parents=True)
            (root / "example/.factory").mkdir()
            (root / "example/.factory/public-denylist.toml").write_text(
                '[[term]]\ntext="local"\nreason="workspace"')
            first = root / "first.toml"
            first.write_text('[[term]]\ntext="Example Corp"\nreason="company"')
            second = root / "second.toml"

            def check(text, *paths):
                args = [sys.executable, Path(__file__).with_name("public_text.py"), "--root", root]
                for path in paths:
                    args.extend(["--denylist", path])
                proc = subprocess.run(args, input=text, capture_output=True, text=True, timeout=10)
                self.assertTrue(proc.stdout, proc.stderr)
                self.assertEqual(json.loads(proc.stdout)["ok"], proc.returncode == 0)
                return proc.returncode

            self.assertEqual(check("local"), 1)
            self.assertEqual(check("local", first), 0)
            self.assertEqual(check("clean", first, second), 2)
            for invalid in ("", "[", "term=1", "term=[1]", '[[term]]\ntext=""\nreason="empty"'):
                second.write_text(invalid)
                self.assertEqual(check("clean", first, second), 2)
            second.write_text('[[term]]\nregex="xyz[0-9]"\nreason="code"')
            self.assertEqual(check("EXAMPLE\nCorp", first, second), 1)
            self.assertEqual(check("XYZ9", first, second), 1)
