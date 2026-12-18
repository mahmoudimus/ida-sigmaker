"""Exercise real project persistence and the separate IDALib reader in Python."""

from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

import idapro
import idaapi

import sigmaker


class ProjectImportIntegrationTest(unittest.TestCase):
    @contextmanager
    def database(self, path, *, save):
        result = idapro.open_database(str(path), True)
        self.assertEqual(result, 0, f"Could not open {path.name} with IDALib")
        try:
            idaapi.auto_wait()
            yield Path(sigmaker._project_idb_path()).resolve()
        finally:
            idapro.close_database(save)

    def test_rename_containing_function(self):
        fixture = Path(__file__).parent / "_resources/bin/test_binary.exe"
        if not fixture.is_file():
            self.skipTest("Test binary not available")
        with tempfile.TemporaryDirectory() as directory:
            target = shutil.copyfile(fixture, Path(directory) / "target.exe")
            with self.database(target, save=False):
                entry, match = 0x140001010, 0x140001012
                original = idaapi.get_name(match)
                pattern = idaapi.get_bytes(match, 12).hex(" ").upper()
                project = sigmaker._SignatureProject.from_table(
                    f"reviewed_function = {pattern}"
                )
                rows = sigmaker._resolve_project(project, function=True)
                self.assertEqual(rows[0].matches, (match,))
                self.assertEqual(rows[0].rename_ea, entry)
                self.assertEqual(rows[0].current_name, idaapi.get_name(entry))
                self.assertFalse(rows[0].eligible(False))
                self.assertTrue(rows[0].eligible(True))
                sigmaker._apply_project_renames(project, rows, [0], True)
                self.assertEqual(idaapi.get_name(entry), "reviewed_function")
                self.assertEqual(idaapi.get_name(match), original)

    def test_import_closed_database_into_open_target(self):
        if not Path(sys.executable).name.lower().startswith("python"):
            self.skipTest("Run this integration test in a standalone Python interpreter")
        fixture = Path(__file__).parent / "_resources/bin/test_binary.exe"
        if not fixture.is_file():
            self.skipTest("Test binary not available")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            source = shutil.copyfile(fixture, root / "source.exe")
            target = shutil.copyfile(fixture, root / "target.exe")
            with self.database(source, save=True) as source_idb:
                self.assertIsNone(sigmaker._load_idb_project())
                # Span multiple netnode blob chunks.
                project = sigmaker._SignatureProject.from_table(
                    "\n".join(f"sample_{i} = 55 48 89 E5" for i in range(150))
                )
                sigmaker._save_idb_project(project)
                self.assertEqual(sigmaker._load_idb_project(), project)

            digest = hashlib.sha256(source_idb.read_bytes()).digest()
            with self.database(target, save=True) as target_idb:
                self.assertNotEqual(target_idb, source_idb)
                self.assertIsNone(sigmaker._load_idb_project())
                active = idaapi.get_root_filename()
                with patch.dict(os.environ, SIGMAKER_IDALIB_PYTHON=sys.executable):
                    imported = sigmaker._import_idb_project(
                        source_idb, lambda: False, lambda _: None
                    )
                self.assertEqual(imported, project)
                self.assertEqual(
                    Path(sigmaker._project_idb_path()).resolve(), target_idb
                )
                self.assertEqual(idaapi.get_root_filename(), active)
                self.assertIsNone(sigmaker._load_idb_project())
                sigmaker._save_idb_project(imported)

            with self.database(target_idb, save=False) as reopened:
                self.assertEqual(reopened, target_idb)
                self.assertEqual(sigmaker._load_idb_project(), project)
            self.assertEqual(hashlib.sha256(source_idb.read_bytes()).digest(), digest)


if __name__ == "__main__":
    unittest.main()
