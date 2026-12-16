"""Run with uv run --no-project --with PySide6-Essentials python -m unittest tests.unit_test_qt."""

import importlib.util
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import MagicMock, patch

try:
    from PySide6.QtCore import Qt
    from PySide6.QtTest import QTest
    from PySide6.QtWidgets import QApplication, QDialog

    KERNEL = "9.2"
except ImportError:
    try:
        from PyQt5.QtCore import Qt
        from PyQt5.QtTest import QTest
        from PyQt5.QtWidgets import QApplication, QDialog

        KERNEL = "9.1"
    except ImportError:
        QApplication = None


@unittest.skipIf(QApplication is None, "requires PySide6 or PyQt5")
class QtTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with patch.dict(os.environ, QT_QPA_PLATFORM="offscreen"):
            cls.app = QApplication.instance() or QApplication([])
        source = Path(__file__).resolve().parents[1] / "src/sigmaker/__init__.py"
        spec = importlib.util.spec_from_file_location("qt_sigmaker", source)
        cls.sm = importlib.util.module_from_spec(spec)
        mocks = {
            name: MagicMock()
            for name in ("idaapi", "ida_allins", "ida_registry", "idc")
        }
        mocks["idaapi"].get_kernel_version.return_value = KERNEL
        mocks["idaapi"].get_first_seg.return_value = None
        with patch.dict(sys.modules, mocks, qt_sigmaker=cls.sm):
            spec.loader.exec_module(cls.sm)

    def setUp(self):
        sm = self.sm
        sm.idaapi.jumpto.reset_mock()
        plugin = MagicMock()
        plugin._settings_store = sm.InMemorySettingsStore()
        plugin._recent = sm.RecentSignatures()
        plugin._recent.add(0x1020, "AA BB CC")
        self.dialog = QDialog()
        self.addCleanup(self.dialog.close)
        self.ui = sm.SigMakerContent(plugin)
        self.ui.build(self.dialog)
        self.ui.show_rows("Fixture", [(None, "IDA", "48 8B 01", "48 8B 01")])
        self.dialog.show()
        self.app.processEvents()

    def test_copy_tracks_last_click(self):
        ui = self.ui
        for tree, text in (
            (ui._result_tree, "48 8B 01"),
            (ui._recent_tree, "AA BB CC"),
            (ui._result_tree, "48 8B 01"),
        ):
            rect = tree.visualItemRect(tree.topLevelItem(0))
            QTest.mouseClick(
                tree.viewport(), Qt.MouseButton.LeftButton, pos=rect.center()
            )
            ui._copy_button.click()
            self.assertEqual(self.app.clipboard().text(), text)

    def test_double_click_copies_recent(self):
        tree = self.ui._recent_tree
        pos = tree.visualItemRect(tree.topLevelItem(0)).center()
        self.app.clipboard().clear()
        QTest.mouseClick(tree.viewport(), Qt.MouseButton.LeftButton, pos=pos)
        QTest.mouseDClick(tree.viewport(), Qt.MouseButton.LeftButton, pos=pos)
        self.assertEqual(self.app.clipboard().text(), "AA BB CC")

    def test_copy_clipped_signature(self):
        ui = self.ui
        text = "48 8B 01 " * 100 + "C3"
        ui.show_rows("Fixture", [(None, "IDA", text, text)])
        self.app.processEvents()
        tree = ui._result_tree
        self.assertGreater(
            tree.fontMetrics().horizontalAdvance(text), tree.columnWidth(1)
        )
        ui._copy_button.click()
        self.assertEqual(self.app.clipboard().text(), text)

    def test_edits_invalidate_matches_and_cancel_pending_searches(self):
        sm, ui = self.sm, self.ui
        ui.focus_search()
        with patch.object(sm.SignatureSearcher, "from_signature") as factory:
            search = factory.return_value.search
            search.return_value = sm.SearchResults([sm.Match(0x1020)], "AA BB CC DD")
            ui._search_edit.setText("AA BB CC DD")
            self.assertTrue(ui._search_timer.isActive())
            QTest.keyClick(ui._search_edit, Qt.Key.Key_Return)
            self.assertFalse(ui._search_timer.isActive())
            self.assertEqual(ui._search_tree.topLevelItemCount(), 1)
            ui._search_edit.setText("48 8B 01 C3")
            self.assertEqual(ui._search_tree.topLevelItemCount(), 0)
            self.assertTrue(ui._search_timer.isActive())
            ui._search_edit.clear()
            self.assertFalse(ui._search_timer.isActive())
            self.assertEqual(ui._search_tree.topLevelItemCount(), 0)
            ui._search_edit.setText("48 8B 01 C3")
            ui._tabs.setCurrentIndex(0)
            self.assertFalse(ui._search_timer.isActive())
            search.assert_called_once_with(scope_ea=None)

    def test_scope_change_refreshes_matches_after_debounce(self):
        sm, ui = self.sm, self.ui
        ui.focus_search()
        sm.idaapi.get_screen_ea.return_value = 0x1000
        with patch.object(sm.SignatureSearcher, "from_signature") as factory:
            search = factory.return_value.search
            search.return_value = sm.SearchResults([sm.Match(0x1020)], "AA BB CC DD")
            ui._search_edit.setText("AA BB CC DD")
            ui.run_search(force=True)
            self.assertEqual(ui._search_tree.topLevelItemCount(), 1)
            search.reset_mock()
            ui._segment_only.click()
            self.assertEqual(ui._search_tree.topLevelItemCount(), 0)
            search.assert_not_called()
            QTest.qWait(ui._search_timer.interval() * 2)
            search.assert_called_once_with(scope_ea=0x1000)
            self.assertEqual(ui._search_tree.topLevelItemCount(), 1)

    def test_search_activation_preserves_creation(self):
        sm, ui = self.sm, self.ui
        self.assertEqual(ui._tabs.currentIndex(), 0)
        ui.focus_search()
        self.assertEqual(ui._tabs.currentIndex(), 1)
        ui._segment_only.setChecked(True)
        sm.idaapi.get_screen_ea.return_value = 0x1000
        with patch.object(sm.SignatureSearcher, "from_signature") as factory:
            search = factory.return_value.search
            search.return_value = sm.SearchResults([sm.Match(0x1020)], "AA BB CC")
            ui._search_edit.setText("AA BB CC")
            QTest.keyClick(ui._search_edit, Qt.Key.Key_Return)
            search.assert_called_once_with(scope_ea=0x1000)
            tree = ui._search_tree
            self.assertEqual(tree.topLevelItemCount(), 1)
            tree.setFocus()
            self.app.processEvents()
            tree.setCurrentItem(tree.topLevelItem(0))
            QTest.keyClick(tree, Qt.Key.Key_Return)
            sm.idaapi.jumpto.assert_called_once_with(0x1020)
        ui._tabs.setCurrentIndex(0)
        self.assertEqual(ui._result_tree.topLevelItem(0).text(1), "48 8B 01")


if __name__ == "__main__":
    unittest.main()
