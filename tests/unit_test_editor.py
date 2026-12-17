"""Offscreen tests of the editor, with IDA instruction and search fixtures."""

import importlib.util
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

try:
    from PySide6 import QtCore as C, QtGui as G, QtWidgets as W
    from PySide6.QtTest import QTest
except ImportError:
    try:
        from PyQt5 import QtCore as C, QtGui as G, QtWidgets as W
        from PyQt5.QtTest import QTest
    except ImportError:
        W = None


@unittest.skipIf(W is None, "requires Qt")
class EditorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with patch.dict(os.environ, QT_QPA_PLATFORM="offscreen"):
            cls.app = W.QApplication.instance() or W.QApplication([])
        path = Path(__file__).resolve().parents[1] / "src/sigmaker/__init__.py"
        spec = importlib.util.spec_from_file_location("editor_sigmaker", path)
        cls.sm = importlib.util.module_from_spec(spec)
        mocks = {
            k: MagicMock() for k in ("idaapi", "ida_allins", "ida_registry", "idc")
        }
        mocks["idaapi"].get_kernel_version.return_value = (
            "9.2" if W.__name__.startswith("PySide6") else "9.1"
        )
        with patch.dict(sys.modules, mocks, editor_sigmaker=cls.sm):
            spec.loader.exec_module(cls.sm)

    def setUp(self):
        sm = self.sm
        self.host = MagicMock(
            _unchecked_range=False, _qt=(W, G, C), _mono=G.QFont(), _auto_search_ok=True
        )
        self.editor = e = sm._SignatureEditor(self.host)
        self.addCleanup(e.widget.close)
        self.addCleanup(e.stop)
        groups = [
            SimpleNamespace(
                offset=i,
                size=3,
                mnemonic="mov",
                mode="x86",
                operands=("rax", "rbx"),
                spans=((), (i + 2,)),
            )
            for i in (0, 3)
        ]
        stub = patch.object(sm._editor, "_instruction_groups", return_value=groups)
        stub.start()
        self.addCleanup(stub.stop)
        self.result = sm.GeneratedSignature(
            sm.Signature(sm.SignatureByte(i, i == 2) for i in range(6)),
            sm.Match(0x1234),
        )
        self.settings = sm.SigMakerSettings(scope_to_segment=True)
        e.load(self.result, self.settings)
        e.widget.show()
        self.app.processEvents()

    def test_edit_undo_formats_find(self):
        e = self.editor
        initial = e.text()
        self.app.clipboard().setText("unchanged")
        e.cells[2].click()
        self.assertEqual(e.text(), "00 01 02 03 04 05")
        e.detail.click()
        self.host._remember_operands.assert_called_once_with(True)
        self.assertEqual(e.text(), "00 01 02 03 04 05")
        e.undo.click()
        self.assertEqual(e.text(), initial)
        self.assertEqual(self.app.clipboard().text(), "unchanged")
        for button, (label, value) in zip(
            e.formats.values(), self.sm.render_all_formats(self.result.signature)
        ):
            self.assertEqual(button.text(), label)
            button.click()
            self.assertEqual(e.copy.text(), "Copy " + label)
            e.copy.click()
            self.assertEqual(self.app.clipboard().text(), value)
        e.find.click()
        self.host._find_edited.assert_called_once_with(initial, 0x1234)

    def test_range_and_reset(self):
        e = self.editor
        e.cells[0].click()
        QTest.mouseClick(
            e.cells[-1],
            C.Qt.MouseButton.LeftButton,
            C.Qt.KeyboardModifier.ShiftModifier,
        )
        self.assertFalse(e.copy.isEnabled())
        self.assertFalse(e.find.isEnabled())
        e.reset.click()
        self.assertEqual(e.text(), "00 01 ? 03 04 05")
        e.undo.click()
        self.assertFalse(e.copy.isEnabled())

    def test_live_count_debounce_and_guards(self):
        sm, e = self.sm, self.editor
        sm.idaapi.getseg.return_value = SimpleNamespace(start_ea=0x1200, end_ea=0x1300)
        with patch.object(sm.SignatureSearcher, "find_all") as search:
            search.return_value = [sm.Match(0x1234)]
            e.cells[2].click()
            e.cells[1].click()
            QTest.qWait(sm._SEARCH_DEBOUNCE_MS + 100)
            search.assert_called_once_with(
                "00 ? 02 03 04 05",
                scope=(0x1200, 0x1300),
                skip_more_than_one=True,
                raise_on_cancel=True,
            )
            self.assertIn("Unique", e.status.text())
            self.host._auto_search_ok = False
            e.cells[0].click()
            self.assertNotIn("Unique", e.status.text())
            self.host._auto_search_ok = True
            e.cells[3].click()
            QTest.qWait(sm._SEARCH_DEBOUNCE_MS + 100)
            search.assert_called_once()

    def test_instruction_hover_jump_and_keyboard_undo(self):
        e = self.editor
        e.detail.click()
        self.app.processEvents()
        panel = e._area.widget()
        title = next(b for b in panel.findChildren(W.QPushButton) if b.text() == "mov")
        title.click()
        self.assertEqual(e.text(), "? ? ? 03 04 05")
        e.widget.activateWindow()
        title.setFocus()
        self.app.processEvents()
        QTest.keyClick(title, C.Qt.Key.Key_Z, C.Qt.KeyboardModifier.ControlModifier)
        self.assertEqual(e.text(), "00 01 ? 03 04 05")
        labels = panel.findChildren(W.QLabel)
        op = next(label for label in labels if label.text() == "rbx")
        self.app.sendEvent(op, C.QEvent(C.QEvent.Type.Enter))
        self.assertTrue(e.cells[2].property("span"))
        self.assertFalse(e.cells[0].property("span"))
        self.app.sendEvent(op, C.QEvent(C.QEvent.Type.Leave))
        self.assertFalse(e.cells[2].property("span"))
        offset = next(label for label in labels if label.text() == "+03")
        QTest.mouseDClick(offset, C.Qt.MouseButton.LeftButton)
        self.sm.idaapi.jumpto.assert_called_with(0x1237)

    def test_partial_and_unverified(self):
        sm, e = self.sm, self.editor
        self.host._unchecked_range = True
        e.load(self.result, self.settings)
        self.assertNotIn("Unique", e.status.text())
        partial = sm.GeneratedSignature(
            self.result.signature,
            self.result.address,
            sm.GenerationStatus.PARTIAL_ON_CANCEL,
            match_count=7,
        )
        e.load(partial, self.settings)
        self.assertIn("Partial", e.status.text())
        self.assertIn("7 matches", e.status.text())
        e.cells[0].click()
        self.assertIn("Partial", e.status.text())
        e.find.click()
        self.assertNotIn("Checking", e.status.text())

    def test_scroll_and_wrap(self):
        sm, e = self.sm, self.editor
        groups = [
            SimpleNamespace(
                offset=i, size=3, mnemonic="mov", operands=(), spans=(), mode="x86"
            )
            for i in range(0, 240, 3)
        ]
        with patch.object(sm._editor, "_instruction_groups", return_value=groups):
            e.load(
                sm.GeneratedSignature(sm.Signature(self.result.signature * 40)),
                self.settings,
            )
        e.widget.resize(480, 360)
        self.app.processEvents()
        lines = e._grid.count()
        self.assertGreater(lines, 1)
        self.assertGreater(e._area.verticalScrollBar().maximum(), 0)
        e.widget.resize(900, 360)
        self.app.processEvents()
        self.assertLess(e._grid.count(), lines)
        e.detail.click()
        e.fit()
        self.app.processEvents()
        self.assertGreater(e._area.verticalScrollBar().maximum(), 0)
        e._area.ensureWidgetVisible(e.cells[-1])
        self.assertGreater(e._area.verticalScrollBar().value(), 0)

    def test_page_edits_preserve_whole_instructions_and_global_offsets(self):
        sm, e = self.sm, self.editor
        signature = sm.Signature(sm.SignatureByte(i % 256, False) for i in range(3000))
        self.assertFalse(e.next.isVisible())

        def decode(address, length):
            self.assertLessEqual(length, 528)
            self.assertEqual((address - 0x1000) % 15, 0)
            return [
                SimpleNamespace(
                    offset=i,
                    size=min(15, length - i),
                    mnemonic="op",
                    mode="x86",
                    operands=("a",),
                    spans=((i,),),
                )
                for i in range(0, length, 15)
            ]

        with patch.object(sm._editor, "_instruction_groups", side_effect=decode):
            e.load(sm.GeneratedSignature(signature, sm.Match(0x1000)), self.settings)
            self.assertEqual(len(e.cells), 510)
            self.assertFalse(e.previous.isEnabled())
            self.assertTrue(e.next.isVisible())
            e.cells[-1].click()
            e.next.click()
            self.assertEqual(e.cells[0].text(), "FE")
            self.assertIn("+1FE", e.cells[0].toolTip())
            QTest.mouseClick(
                e.cells[1],
                C.Qt.MouseButton.LeftButton,
                C.Qt.KeyboardModifier.ShiftModifier,
            )
            self.assertEqual(e.text().split()[508:513], ["FC", "?", "?", "?", "00"])
            self.assertFalse(e._timer.isActive())
            e.undo.click()
            self.assertEqual(e.text().split()[509:512], ["?", "FE", "FF"])
            e.detail.click()
            e.cells[1].click()
            self.assertEqual(e.text().split()[511], "?")
            self.assertEqual(e.text().split()[1], "01")
            e.previous.click()
            e.undo.click()
            self.assertEqual(e.text().split()[511], "FF")
            e.reset.click()
            self.assertLess(len(e.output.toPlainText()), len(e.text()))
            e.copy.click()
            self.assertEqual(self.app.clipboard().text(), format(signature, "ida"))
        e.load(self.result, self.settings)
        self.assertEqual(len(e.cells), 6)
        self.assertFalse(e.next.isVisible())
