"""Offscreen tests of the editor, with IDA instruction and search fixtures."""

import importlib.util
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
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
        mocks = {"idaapi": MagicMock()}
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

    def test_literal_tooltip_and_hover_hint(self):
        editor = self.editor
        editor.groups[0].operands = ("Box<b>item</b> & value",)
        editor._build()
        cell = editor.cells[0]
        expected = "+00   00   ·   mov Box<b>item</b> & value"
        self.assertEqual(editor.hint.textFormat(), C.Qt.TextFormat.PlainText)
        self.app.sendEvent(cell, C.QEvent(C.QEvent.Type.Enter))
        self.assertEqual(editor.hint.text(), expected)
        self.assertIn("&lt;b&gt;item&lt;/b&gt; &amp; value", cell.toolTip())

    def test_grouped_controls_and_instruction_rules(self):
        e = self.editor
        e.widget.resize(720, 440)
        e.detail.click()
        self.app.processEvents()
        self.assertGreater(e._area.frameWidth(), 0)
        self.assertGreater(e._grid.contentsMargins().left(), 0)
        panel = e._area.widget()
        image = panel.grab().toImage()
        y = (e._grid.cellRect(0, 0).bottom() + e._grid.cellRect(1, 0).top()) // 2
        ratio = image.devicePixelRatio()
        pixels = [image.pixel(int(x * ratio), int(y * ratio)) for x in range(12, 92)]
        self.assertGreater(sum(a != b for a, b in zip(pixels, pixels[1:])), 8)
        self.assertIn("dashed", panel.styleSheet())
        buttons = list(e.formats.values())
        for left, right in zip(buttons, buttons[1:]):
            self.assertEqual(left.geometry().right() + 1, right.x())
        buttons[-1].click()
        self.assertEqual([b.isChecked() for b in buttons], [False, False, False, True])
        checked = buttons[-1].grab().toImage()
        self.assertEqual(checked.pixelColor(checked.width() // 2, 3), e.widget.palette().highlight().color())

    def test_editor_uses_host_dark_palette_without_changing_it(self):
        original = self.app.palette()
        palette = G.QPalette(original)
        roles = G.QPalette.ColorRole
        for role, color in (
            (roles.Window, "#202124"), (roles.WindowText, "#eeeeee"),
            (roles.Base, "#191919"), (roles.Text, "#eeeeee"),
            (roles.Highlight, "#873dcc"), (roles.HighlightedText, "#ffffff"),
        ):
            palette.setColor(role, G.QColor(color))
        self.addCleanup(self.app.setPalette, original)
        self.app.setPalette(palette)
        editor = self.sm._SignatureEditor(self.host)
        self.addCleanup(editor.widget.close)
        self.addCleanup(editor.stop)
        editor.load(self.result, self.settings)
        editor.widget.show()
        self.app.processEvents()
        self.assertEqual(self.app.palette().highlight(), palette.highlight())
        self.assertEqual(editor.output.palette().base(), palette.base())
        selected = next(button for button in editor.formats.values() if button.isChecked())
        image = selected.grab().toImage()
        self.assertEqual(image.pixelColor(image.width() // 2, 3), palette.highlight().color())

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

    def test_large_selection_is_lazy_and_actions_use_the_full_pattern(self):
        sm, e = self.sm, self.editor
        self.host._unchecked_range = True
        sig = sm.Signature(sm.SignatureByte(i % 256, i in (2, 512)) for i in range(513))
        result = sm.GeneratedSignature(sig, sm.Match(0x1234))
        settings = sm.SigMakerSettings(
            scope_to_segment=True, preferred_format=sm.SignatureType.Mask
        )
        e.cells[0].click()
        self.assertTrue(e._timer.isActive())
        lengths = []
        original = sm.Signature.__format__

        def track(pattern, fmt):
            lengths.append(len(pattern))
            return original(pattern, fmt)

        with (
            patch.object(sm.Signature, "__format__", track),
            patch.object(sm._editor, "_instruction_groups") as decode,
        ):
            e.load(result, settings)
            self.assertTrue(e.formats[settings.preferred_format].isChecked())
            for button in e.formats.values():
                button.click()
            decode.assert_not_called()
        self.assertEqual(set(lengths), {128})
        self.assertFalse(e._timer.isActive())
        self.assertFalse(e.cells)
        self.assertFalse(e.groups)
        for control in (e._area, e._pager, e.detail, e.hint, e.undo, e.reset):
            self.assertFalse(control.isVisible())
        self.assertIn("Unchecked", e.status.text())
        self.assertIn("513 bytes", e.info.text())
        self.assertIn("2 wildcards", e.info.text())
        self.assertTrue(e.find.isVisible())
        self.assertEqual(e.find.text(), "Check uniqueness")
        self.assertTrue(e.add.isEnabled())
        self.assertTrue(e.export.isVisible())
        for fmt, button in e.formats.items():
            button.click()
            self.assertIn("128 of 513", e.feedback.text())
            self.assertEqual(e.copy.text(), "Copy all")
            e.copy.click()
            self.assertEqual(self.app.clipboard().text(), format(sig, fmt.value))
        self.app.clipboard().clear()
        e.widget.activateWindow()
        e.output.setFocus()
        e.output.selectAll()
        self.app.processEvents()
        QTest.keyClick(e.output, C.Qt.Key.Key_C, C.Qt.KeyboardModifier.ControlModifier)
        self.assertEqual(self.app.clipboard().text(), format(sig, fmt.value))
        with patch.object(W.QFileDialog, "getSaveFileName", return_value=("", "")):
            e.export.click()
        self.assertEqual(e.export.text(), "Export…")
        with TemporaryDirectory() as directory:
            path = Path(directory, "pattern.txt")
            with patch.object(
                W.QFileDialog, "getSaveFileName", return_value=(str(path), "")
            ):
                e.export.click()
            self.assertEqual(path.read_text(), format(sig, fmt.value))
        e.find.click()
        self.host._find_edited.assert_called_once_with(format(sig, "ida"), 0x1234)

    def test_selection_boundary_and_chunk_transitions(self):
        sm, e = self.sm, self.editor
        self.host._unchecked_range = True
        sig = sm.Signature(self.result.signature * 86)
        result = sm.GeneratedSignature(sig, sm.Match(0x1234))
        e.load(result, self.settings)
        e.load(result, self.settings, verify_range=True)
        self.assertTrue(e.next.isVisible())
        self.assertTrue(e.cells)
        e.load(result, self.settings)
        e.load(sm.GeneratedSignature(sm.Signature(sig[:512])), self.settings)
        self.assertTrue(e.cells)
        self.assertFalse(e.next.isVisible())
        self.assertFalse(e.export.isVisible())
        self.assertTrue(e.detail.isVisible())
        self.assertTrue(e.find.isVisible())
        self.assertEqual(e.find.text(), "Find matches")
        self.assertNotIn("Preview", e.feedback.text())
        e.cells[0].click()
        self.assertTrue(e.text().startswith("? "))

    def test_preview_fits_eight_rows_and_restores_compact_height(self):
        sm, e = self.sm, self.editor
        self.host._unchecked_range = True
        compact = e.output.minimumHeight()
        e.widget.resize(900, 240)
        e.load(
            sm.GeneratedSignature(sm.Signature(self.result.signature * 86)),
            self.settings,
        )
        self.app.processEvents()
        self.assertEqual(e.output.blockCount(), 8)
        self.assertGreaterEqual(
            e.output.minimumHeight(), 8 * e.output.fontMetrics().lineSpacing() + 14
        )
        self.assertEqual(e.output.verticalScrollBar().maximum(), 0)
        e.load(self.result, self.settings)
        self.assertEqual(e.output.minimumHeight(), compact)
        self.assertEqual(e.output.maximumHeight(), compact)
