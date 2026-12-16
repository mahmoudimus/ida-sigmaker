"""Project persistence and isolated IDALib imports without an installed IDA."""

import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import MagicMock, patch

with patch.dict(
    sys.modules,
    {
        "idaapi": MagicMock(Form=object, plugin_t=object, UI_Hooks=object),
        "ida_allins": types.ModuleType("ida_allins"),
        "ida_registry": MagicMock(),
        "idc": MagicMock(),
    },
):
    import sigmaker as sm


class ProjectStorageTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root / "old.i64"
        self.source.write_bytes(b"IDA2test")
        env = patch.dict(os.environ, SIGMAKER_IDALIB_PYTHON=sys.executable)
        env.start()
        self.addCleanup(env.stop)
        self.project = sm._SignatureProject(
            "Atlas", "old.i64", "x86-64", (sm._ProjectEntry("Alpha", "AA BB"),)
        )

    def test_noncreating_read_and_explicit_write(self):
        nodes = MagicMock()
        node = nodes.netnode.return_value
        with patch.dict(sys.modules, ida_netnode=nodes):
            node.getblob.return_value = None
            self.assertIsNone(sm._load_idb_project())
            nodes.netnode.assert_called_once_with(sm._PROJECT_NODE, 0, False)
            sm._save_idb_project(self.project)
            nodes.netnode.assert_called_with(sm._PROJECT_NODE, 0, True)
            node.setblob.assert_called_once_with(self.project.to_bytes(), 0, "P")
            node.getblob.return_value = self.project.to_bytes()
            self.assertEqual(sm._load_idb_project(), self.project)
            node.setblob.return_value = False
            with self.assertRaises(OSError):
                sm._save_idb_project(self.project)

    def test_atomic_json(self):
        with self.assertRaises(ValueError):
            sm._save_json_project(self.source, self.project)
        self.assertEqual(self.source.read_bytes(), b"IDA2test")
        path = self.root / "project.json"
        sm._save_json_project(path, self.project)
        self.assertEqual(sm._load_json_project(path), self.project)
        with patch("os.replace", side_effect=PermissionError):
            with self.assertRaises(PermissionError):
                sm._save_json_project(path, self.project)
        self.assertEqual(path.read_bytes(), self.project.to_bytes())
        self.assertEqual(set(self.root.iterdir()), {path, self.source})

    def test_reject_unsafe_before_helper(self):
        link = self.root / "link.i64"
        link.symlink_to(self.source)
        bad = self.root / "bad.i64"
        bad.write_bytes(b"junk")
        self.source.with_suffix(".id0").touch()
        with patch("subprocess.Popen") as launch:
            for path in (
                link,
                bad,
                self.source,
                self.root / "missing.i64",
                self.root / "a.exe",
            ):
                with self.subTest(path=path), self.assertRaises((OSError, ValueError)):
                    sm._import_idb_project(path, lambda: False, print)
            launch.assert_not_called()

    def test_helper_gets_private_copy_and_clean_environment(self):
        code = f"""
import os, sys, pathlib
copy, output = map(pathlib.Path, sys.argv[1:3])
assert 'PYTHONPATH' not in os.environ
assert copy.parent == output.parent
assert copy.read_bytes() == b'IDA2test'
copy.write_bytes(b'changed')
output.write_bytes({self.project.to_bytes()!r})
"""
        with (
            patch.dict(os.environ, PYTHONPATH="bad"),
            patch.object(sm, "_PROJECT_HELPER", code),
        ):
            result = sm._import_idb_project(self.source, lambda: False, lambda _: None)
        self.assertEqual(result, self.project)
        self.assertEqual(self.source.read_bytes(), b"IDA2test")

    def test_cancel_running_child(self):
        with patch("subprocess.Popen") as launch:
            child = launch.return_value.__enter__.return_value
            child.poll.return_value = None
            with self.assertRaises(InterruptedError):
                sm._import_idb_project(
                    self.source, lambda: launch.called, lambda _: None
                )
            child.kill.assert_called_once()
            self.assertFalse(Path(launch.call_args.kwargs["cwd"]).exists())

    def test_cancel_and_timeout(self):
        with self.assertRaises(InterruptedError):
            sm._import_idb_project(self.source, lambda: True, print)
        with (
            patch.object(sm, "_PROJECT_HELPER", "import time; time.sleep(10)"),
            patch.object(sm, "_PROJECT_TIMEOUT", 0.2),
        ):
            with self.assertRaises(TimeoutError):
                sm._import_idb_project(self.source, lambda: False, print)
