"""Offscreen Project interaction checks with a simulated IDA database."""

import threading
import unittest
from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import patch

from tests import unit_test_qt as qt


@unittest.skipIf(qt.QApplication is None, "requires PySide6 or PyQt5")
class ProjectTests(unittest.TestCase):
    setUpClass = classmethod(qt.QtTests.setUpClass.__func__)

    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        sm = self.sm
        self.path = stack.enter_context(
            patch.object(sm, "_project_idb_path", return_value="current.i64")
        )
        self.load = stack.enter_context(
            patch.object(sm, "_load_idb_project", return_value=None)
        )
        self.save = stack.enter_context(patch.object(sm, "_save_idb_project"))
        stack.enter_context(patch.object(sm, "_project_python", return_value="python"))
        stack.enter_context(
            patch.object(sm, "_project_context", return_value=("current", "x64"))
        )
        self.project = sm._SignatureProject(
            "Atlas",
            "old",
            "x64",
            (
                sm._ProjectEntry("first", "AA BB"),
                sm._ProjectEntry("second", "CC DD"),
            ),
        )
        stack.enter_context(
            patch.object(
                sm,
                "_resolve_project",
                side_effect=lambda p: [
                    SimpleNamespace(
                        entry=e,
                        status="Unique",
                        matches=(0x100 + i,),
                        current_name="old",
                        reason="Keep existing name" if i else "Ready",
                        eligible=lambda override, i=i: not i or override,
                    )
                    for i, e in enumerate(p.entries)
                ],
            )
        )
        qt.QtTests.setUp(self)
        self.load.assert_not_called()
        self.ui._tabs.setCurrentIndex(2)
        self.page = self.ui._project_page

    def test_preview_separate_from_save_and_reopen(self):
        page = self.page
        page.preview(self.project)
        self.assertIsNone(page.project)
        page.accept.click()
        self.assertEqual(page.project, self.project)
        self.save.assert_not_called()
        other = self.sm.SigMakerContent(self.ui._plugin)
        dialog = qt.QDialog()
        self.addCleanup(dialog.close)
        other.build(dialog)
        other._tabs.setCurrentIndex(2)
        self.assertEqual(other._project_page.project, self.project)
        other._project_page.save.click()
        self.save.assert_called_once()
        self.path.return_value = "elsewhere.i64"
        other._tabs.setCurrentIndex(0)
        other._tabs.setCurrentIndex(2)
        self.assertIsNone(other._project_page.project)

    def test_replacement_requires_individual_opt_in(self):
        page = self.page
        page.preview(self.project)
        page.accept.click()
        page.review.click()
        self.assertEqual(page.selected(), [0])
        page.override.click()
        self.assertEqual(page.selected(), [0])
        page.tree.topLevelItem(1).setCheckState(0, qt.Qt.CheckState.Checked)
        self.assertEqual(page.selected(), [0, 1])
        page.override.click()
        with patch.object(
            self.sm, "_apply_project_renames", return_value="Done"
        ) as apply:
            page.apply.click()
            self.assertEqual(apply.call_args.args[2:], ([0], False))

    def test_cancel_and_switch_ignore_worker_result(self):
        page = self.page
        done = threading.Event()

        def worker(path, cancelled, progress):
            progress("Reading")
            done.set()
            return self.project

        with patch.object(self.sm, "_import_idb_project", side_effect=worker):
            for cancel in (True, False):
                done.clear()
                page.read_idb("old.i64")
                self.assertTrue(done.wait(2))
                if cancel:
                    page.cancel.click()
                else:
                    self.path.return_value = "next.i64"
                qt.QTest.qWait(160)
                self.assertIsNone(page.incoming)
                self.assertIsNone(page.project)
                self.assertFalse(page.timer.isActive())

    def test_add_uses_edited_ida_mask(self):
        sm = self.sm
        signature = sm.Signature(sm.SignatureByte(n, False) for n in range(4))
        self.ui.show_signature_result(
            sm.GeneratedSignature(signature), sm.SigMakerSettings()
        )
        editor = self.ui._editor
        editor.cells[1].click()
        with patch.object(
            self.ui._qt[0].QInputDialog, "getText", return_value=("edited", True)
        ):
            editor.add.click()
        (entry,) = self.page.project.entries
        self.assertEqual(entry.name, "edited")
        self.assertEqual(entry.pattern, format(editor._signature, "ida"))
        self.assertIn("?", entry.pattern)
        self.save.assert_not_called()

    def test_successful_worker_previews_without_writes(self):
        page = self.page
        threads = []

        def worker(path, cancelled, progress):
            threads.append(threading.get_ident())
            return self.project

        with patch.object(self.sm, "_import_idb_project", side_effect=worker):
            page.read_idb("old.i64")
            qt.QTest.qWait(200)
        self.assertNotEqual(threads[0], threading.get_ident())
        self.assertIsNone(page.project)
        self.assertEqual(page.incoming, self.project)
        self.save.assert_not_called()

    def test_bad_saved_project_keeps_import_available(self):
        self.load.side_effect = ValueError("broken project")
        self.path.return_value = "broken.i64"
        self.page.open()
        self.assertIn("broken project", self.page.note.text())
        self.assertFalse(self.page.from_json.isHidden())
        self.page.preview(self.project)
        self.page.accept.click()
        self.assertEqual(self.page.project, self.project)

    def test_poll_catches_database_close(self):
        self.page.read_idb("old.i64")
        self.path.side_effect = RuntimeError("closing")
        self.page.poll()
        self.assertFalse(self.page.timer.isActive())

    def test_script_export_rejects_database_and_writes_python(self):
        import tempfile
        from pathlib import Path

        page = self.page
        page.preview(self.project)
        page.accept.click()
        page.review.click()
        widgets = self.ui._qt[0]
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "build.i64"
            target.write_bytes(b"original")
            script = target.with_suffix(".py")
            with (
                patch.object(self.sm, "_project_script", return_value="# example"),
                patch.object(widgets.QDialog, "exec", return_value=1),
                patch.object(
                    widgets.QFileDialog,
                    "getSaveFileName",
                    side_effect=[(str(target), ""), (str(script), "")],
                ),
            ):
                page.script.click()
                self.assertEqual(target.read_bytes(), b"original")
                page.script.click()
                self.assertEqual(script.read_text(), "# example")

    def test_unavailable_import_keeps_json_and_table_enabled(self):
        with patch.object(self.sm, "_project_python", return_value=None):
            self.page.render()
        self.assertFalse(self.page.from_db.isEnabled())
        self.assertTrue(self.page.from_json.isEnabled())
        self.assertTrue(self.page.table.isEnabled())
        self.assertFalse(self.page.unavailable.isHidden())

    def test_script_export_rechecks_after_dialog(self):
        import tempfile
        from pathlib import Path

        page = self.page
        page.set_project(self.project)
        page.review.click()
        widgets = self.ui._qt[0]
        with tempfile.TemporaryDirectory() as folder:
            script = Path(folder) / "rename.py"
            with (
                patch.object(self.sm, "_project_script", side_effect=["old", "new"]),
                patch.object(widgets.QDialog, "exec", return_value=1),
                patch.object(
                    widgets.QFileDialog,
                    "getSaveFileName",
                    return_value=(str(script), ""),
                ),
            ):
                page.script.click()
            self.assertFalse(script.exists())
            self.assertIn("review again", page.note.text())
