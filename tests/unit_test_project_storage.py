"""Project persistence and isolated IDALib imports without an installed IDA."""

from dataclasses import replace
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

with patch.dict(
    sys.modules,
    idaapi=MagicMock(Form=object, plugin_t=object, UI_Hooks=object),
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
            "Atlas", "old.i64", "x86-64", (sm._ProjectEntry(" Δ::A<int>::~A() ", "AA BB"),)
        )

    def test_helper_failure_messages(self):
        for status, error, message in (
            (4, ValueError, "No SigMaker project"),
            (2, RuntimeError, "IDALib unavailable in the selected Python"),
            (3, RuntimeError, "could not read"),
            (0, RuntimeError, "could not read"),  # success without output
        ):
            with self.subTest(status=status), patch("subprocess.Popen") as launch:
                child = launch.return_value.__enter__.return_value
                child.poll.return_value = child.returncode = status
                with self.assertRaisesRegex(error, message):
                    sm._import_idb_project(self.source, lambda: False, lambda _: None)
                self.assertFalse(Path(launch.call_args.kwargs["cwd"]).exists())

    def test_source_replaced_before_copy(self):
        replacement = self.root / "replacement.i64"
        replacement.write_bytes(b"IDA2next")
        with patch("subprocess.Popen") as launch:
            with self.assertRaisesRegex(ValueError, "Source IDB changed"):
                sm._import_idb_project(
                    self.source,
                    lambda: False,
                    lambda _: replacement.replace(self.source),
                )
            launch.assert_not_called()

    def test_invalid_python_override_stops_import(self):
        with (
            patch.dict(os.environ, SIGMAKER_IDALIB_PYTHON="python"),
            patch("subprocess.Popen") as launch,
        ):
            with self.assertRaisesRegex(RuntimeError, "Set SIGMAKER_IDALIB_PYTHON"):
                sm._import_idb_project(self.source, lambda: False, lambda _: None)
            launch.assert_not_called()

    def test_discover_python_requires_idapro(self):
        for platform, executable, package in (
            ("nt", "Scripts/python.exe", "Lib/site-packages/idapro"),
            ("posix", "bin/python", "lib/python3.10/site-packages/idapro"),
        ):
            base = self.root / platform
            prefix = base / ".venv"
            python = prefix / executable
            python.parent.mkdir(parents=True)
            python.touch(mode=0o755)
            with (
                self.subTest(platform=platform),
                patch.dict(os.environ, clear=True, IDA_PREFIX=str(base)),
                patch.object(sys, "prefix", "relative"),
                patch.object(sys, "exec_prefix", str(self.root)),
                patch.object(sm, "os", wraps=os) as platform_os,
            ):
                platform_os.name = platform
                self.assertIsNone(sm._project_python())
                (prefix / package).mkdir(parents=True)
                self.assertEqual(sm._project_python(), str(python))

    def test_project_identity_and_path(self):
        with (
            patch.object(sm, "idaapi") as api,
            patch.object(sm, "_instruction_mode", return_value="x86-64"),
        ):
            api.get_root_filename.return_value = "old.exe"
            api.retrieve_input_file_md5.return_value = bytes(range(16))
            self.assertEqual(
                sm._project_context(),
                ("old.exe (000102030405060708090a0b0c0d0e0f)", "x86-64"),
            )
            api.retrieve_input_file_md5.return_value = b"short"
            self.assertEqual(sm._project_context(), ("old.exe", "x86-64"))
            api.get_path.return_value = str(self.source)
            self.assertEqual(sm._project_idb_path(), str(self.source))
            api.get_path.assert_called_once_with(api.PATH_TYPE_IDB)
            api.get_path.return_value = None
            self.assertEqual(sm._project_idb_path(), "")

    def test_reject_invalid_project_before_save(self):
        for changes, message in (
            ({"name": " "}, "named project"),
            ({"entries": self.project.entries * 10001}, "at most 10000"),
            ({"entries": (sm._ProjectEntry("x\0y", "AA"),)}, "Invalid name at entry 1"),
            (
                {"entries": (sm._ProjectEntry("A", "AA\n"),)},
                "Invalid pattern at entry 1",
            ),
            (
                {"entries": (sm._ProjectEntry("A", "A" * 16385),)},
                "Invalid pattern at entry 1",
            ),
            (
                {"entries": (sm._ProjectEntry("A", "AA", function="yes"),)},
                "Invalid rename target at entry 1",
            ),
            (
                {"entries": (sm._ProjectEntry("A", "AA", function=1),)},
                "Invalid rename target at entry 1",
            ),
        ):
            with (
                self.subTest(message=message),
                self.assertRaisesRegex(ValueError, message),
            ):
                replace(self.project, **changes).to_bytes()

    def test_entry_rename_target_serialization_is_backward_compatible(self):
        import json

        # Default entries omit "function" to stay byte-compatible with v1 JSON.
        raw_default = json.loads(self.project.to_bytes())
        self.assertNotIn("function", raw_default["entries"][0])
        mixed = replace(
            self.project,
            entries=(
                sm._ProjectEntry("Func", "AA BB", function=True),
                sm._ProjectEntry("Offset", "CC DD", function=False),
                sm._ProjectEntry("Follow", "EE FF"),
            ),
        )
        encoded = mixed.to_bytes()
        decoded = sm._SignatureProject.from_bytes(encoded)
        self.assertEqual(decoded, mixed)
        parsed = json.loads(encoded)["entries"]
        self.assertIs(parsed[0]["function"], True)
        self.assertIs(parsed[1]["function"], False)
        self.assertNotIn("function", parsed[2])

    def test_reject_invalid_json_structure(self):
        for data, message in (
            (b'{"version":1,"entries":{}}', "Invalid project entry list"),
            (
                b'{"version":1,"entries":[' + b"{}," * 10000 + b"{}]}",
                "Invalid project entry list",
            ),
        ):
            with (
                self.subTest(message=message),
                self.assertRaisesRegex(ValueError, message),
            ):
                sm._SignatureProject.from_bytes(data)

    def test_json_recursion_is_reported_as_invalid_project(self):
        with patch.object(sm.json, "loads", side_effect=RecursionError):
            with self.assertRaisesRegex(ValueError, "nesting too deep"):
                sm._SignatureProject.from_bytes(b"[]")

    def test_project_size_limits_count_encoded_bytes(self):
        with patch.object(sm, "_PROJECT_MAX_BYTES", len(self.project.to_bytes()) - 1):
            with self.assertRaisesRegex(ValueError, "Project exceeds"):
                self.project.to_bytes()
        with self.assertRaisesRegex(ValueError, "Table exceeds"):
            sm._SignatureProject.from_table("é" * (2 * 1024 * 1024 + 1))

    def test_noncreating_read_and_explicit_write(self):
        nodes = MagicMock()
        node = nodes.netnode.return_value
        with patch.object(sm, "idaapi", nodes):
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
