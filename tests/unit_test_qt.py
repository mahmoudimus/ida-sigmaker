"""Run with uv run --no-project --with PySide6-Essentials python -m unittest tests.unit_test_qt."""

import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from tools.build_standalone import build_standalone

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
    standalone = False

    @classmethod
    def setUpClass(cls):
        with patch.dict(os.environ, QT_QPA_PLATFORM="offscreen"):
            cls.app = QApplication.instance() or QApplication([])
        if cls.standalone:
            tmp = tempfile.TemporaryDirectory()
            cls.addClassCleanup(tmp.cleanup)
            source = Path(tmp.name) / "sigmaker.py"
            source.write_text(build_standalone(), encoding="utf-8")
        else:
            source = Path(__file__).resolve().parents[1] / "src/sigmaker/__init__.py"
        spec = importlib.util.spec_from_file_location("qt_sigmaker", source)
        cls.sm = importlib.util.module_from_spec(spec)
        mocks = {"idaapi": MagicMock()}
        mocks["idaapi"].plugin_t = object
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

    def test_code_font_follows_disassembly_view(self):
        sm, ui = self.sm, self.ui
        W, G, _ = ui._qt
        view = W.QWidget()
        font = G.QFont(ui._mono)
        font.setFamily(G.QFontInfo(font).family())
        font.setPixelSize(26)
        font.setBold(True)
        view.setFont(font)
        api = sm.idaapi
        with patch.object(api, "get_last_widget", return_value=None), patch.object(
            api, "find_widget", return_value=object()
        ), patch.object(api, "get_widget_type", return_value=api.BWN_DISASM), patch.object(
            api.PluginForm, "TWidgetToPyQtWidget", return_value=view
        ):
            dialog = W.QDialog()
            self.addCleanup(dialog.close)
            content = sm.SigMakerContent(ui._plugin)
            content.build(dialog)
        self.assertEqual(content._mono.pixelSize(), 26)
        self.assertTrue(content._mono.bold())
        self.assertEqual(content._search_edit.font().pixelSize(), 26)
        self.assertEqual(content._project_page.pattern.font().pixelSize(), 26)
        self.assertEqual(content._source.font().pixelSize(), 26)
        self.assertNotEqual(content._tabs.font().pixelSize(), 26)
        sig = sm.Signature([sm.SignatureByte(0x90, False)])
        content.show_signature_result(sm.GeneratedSignature(sig), sm.SigMakerSettings())
        cell = content._editor.cells[0]
        self.assertEqual(cell.font().pixelSize(), 26)
        self.assertGreaterEqual(cell.height(), cell.fontMetrics().height() + 4)

    def test_code_font_fallback_order(self):
        api = self.sm.idaapi
        with patch.object(api, "get_last_widget", side_effect=RuntimeError("no view")):
            content = self.sm.SigMakerContent(self.ui._plugin, search_only=True)
            dialog = QDialog()
            content.build(dialog)
        self.assertEqual(content._mono.families()[:5], [
            "JetBrains Mono", "Cascadia Mono", "IBM Plex Mono", "Menlo", "Consolas"
        ])
        self.assertTrue(self.ui._qt[1].QFontInfo(content._mono).fixedPitch())

    def test_missing_listing_family_uses_fallback_at_listing_size(self):
        api = self.sm.idaapi
        W, G, _ = self.ui._qt
        view = W.QWidget()
        font = G.QFont("Missing SigMaker Test Font")
        font.setStyleHint(G.QFont.StyleHint.Monospace)
        font.setPixelSize(21)
        view.setFont(font)
        with patch.object(api, "get_last_widget", return_value=object()), patch.object(
            api, "get_widget_type", return_value=api.BWN_DISASM
        ), patch.object(api.PluginForm, "TWidgetToPyQtWidget", return_value=view):
            content = self.sm.SigMakerContent(self.ui._plugin, search_only=True)
            dialog = QDialog()
            content.build(dialog)
        self.assertEqual(content._mono.families()[0], "JetBrains Mono")
        self.assertEqual(content._mono.pixelSize(), 21)

    def test_short_signature_fits_on_first_load_and_return_from_project(self):
        sm, ui = self.sm, self.ui
        self.dialog.resize(720, 840)
        sig = sm.Signature([sm.SignatureByte(0x90, False)])
        result = sm.GeneratedSignature(sig)
        for _ in range(2):
            ui.show_signature_result(result, sm.SigMakerSettings())
            self.app.processEvents()
            editor = ui._editor
            for returning in (False, True):
                if returning:
                    ui._tabs.setCurrentIndex(2)
                    self.app.processEvents()
                    ui._tabs.setCurrentIndex(0)
                    self.app.processEvents()
                limit = self.dialog.minimumSizeHint().height() + 24
                self.assertLessEqual(self.dialog.height(), limit)
                # Qt can prefer a taller viewport, but hidden tabs must not
                # increase the preferred height beyond Create's own hint.
                create = ui._tabs.currentWidget()
                preferred_extra = create.sizeHint().height() - create.minimumSizeHint().height()
                self.assertLessEqual(self.dialog.sizeHint().height(), limit + preferred_extra)
                self.assertEqual(editor._area.verticalScrollBar().maximum(), 0)
            self.dialog.resize(720, 840)
            self.app.processEvents()
            self.assertGreater(editor._area.height(), 240)

    def test_dense_result_rows(self):
        W, G, _ = self.ui._qt
        for tree in (self.ui._search_tree, self.ui._result_tree, self.ui._recent_tree):
            item = W.QTreeWidgetItem(["0x100", "main"])
            item.setFont(0, self.ui._mono)
            tree.addTopLevelItem(item)
            height = tree.sizeHintForIndex(tree.indexFromItem(item)).height()
            text = max(tree.fontMetrics().height(), G.QFontMetrics(self.ui._mono).height())
            self.assertGreaterEqual(height, text)
            self.assertLessEqual(height, text + 5)

    def test_macos_tabs_use_compact_frame_without_restyling_host(self):
        W = self.ui._qt[0]
        host_style = self.app.style()
        dialog = QDialog()
        self.addCleanup(dialog.close)
        ui = self.sm.SigMakerContent(self.ui._plugin)
        with patch.object(sys, "platform", "darwin"):
            ui.build(dialog)
        dialog.resize(640, 480)
        dialog.show()
        self.app.processEvents()
        tabs = ui._tabs
        self.assertIs(self.app.style(), host_style)
        self.assertIs(tabs.currentWidget().style(), host_style)
        self.assertIs(tabs.style().parent(), tabs)
        self.assertEqual(tabs.style().objectName().lower(), "fusion")
        self.assertIs(tabs.tabBar().style(), tabs.style())
        self.assertEqual(tabs.tabBar().x(), 0)
        corner = tabs.cornerWidget()
        pane = tabs.findChild(W.QStackedWidget)
        for button in corner.findChildren(W.QToolButton):
            self.assertGreaterEqual(corner.y() + button.y(), 0)
            self.assertGreaterEqual(pane.y() - corner.y() - button.y() - button.height(), 6)
        for index in (0, 1):
            self.assertEqual(tabs.widget(index).layout().getContentsMargins(), (9, 9, 9, 9))

    def test_corner_tools_clear_pane(self):
        W = self.ui._qt[0]
        tabs = self.ui._tabs
        bar, corner = tabs.tabBar(), tabs.cornerWidget()
        for name in ("Fusion", "Windows"):
            style = W.QStyleFactory.create(name)
            if style is None:
                continue
            style.setParent(tabs)
            for widget in (tabs, bar, *corner.findChildren(W.QToolButton)):
                widget.setStyle(style)
            for pixels in (13, 22):
                with self.subTest(style=name, pixels=pixels):
                    font = tabs.font()
                    font.setPixelSize(pixels)
                    tabs.setFont(font)
                    self.dialog.resize(480, 500)
                    self.app.processEvents()
                    pane = tabs.findChild(W.QStackedWidget)
                    about, settings = (corner.layout().itemAt(i).widget() for i in range(2))
                    self.assertGreaterEqual(settings.x() - about.x() - about.width(), 8)
                    inset = tabs.width() - corner.x() - settings.x() - settings.width()
                    self.assertTrue(8 <= inset <= 12, inset)
                    self.assertLess(bar.geometry().right(), corner.x() + about.x())
                    for button in (about, settings):
                        self.assertTrue(corner.rect().contains(button.geometry()))
                        self.assertGreaterEqual(button.height(), button.sizeHint().height())
                        self.assertGreaterEqual(button.width(), button.sizeHint().width())
                        bottom = corner.y() + button.y() + button.height()
                        self.assertGreaterEqual(pane.y() - bottom, 6)
                    self.assertLessEqual(abs(bar.y() + bar.height() - pane.y()), 4)

    def test_about_credits_project_tester_and_keeps_settings_accessible(self):
        W = self.ui._qt[0]
        corner = self.ui._tabs.cornerWidget()
        buttons = {b.text(): b for b in corner.findChildren(W.QToolButton)}
        about, settings = buttons["About…"], buttons["Settings…"]
        self.assertLess(about.geometry().right(), settings.geometry().left())
        about.click()
        box = self.ui._tabs.findChild(W.QDialog, "sigmakerAbout")
        self.assertTrue(box.isVisible())
        logo = box.findChild(W.QLabel, "aboutLogo")
        self.assertIsNotNone(logo)
        self.assertFalse(logo.pixmap().isNull())
        labels = box.findChildren(W.QLabel)
        text = " ".join(label.text() for label in labels)
        self.assertIn(self.sm.PLUGIN_VERSION, text)
        self.assertIn("Mahmoud Abdelkader", text)
        links = " ".join(label.text() for label in labels if label.openExternalLinks())
        for url in (
            "https://github.com/mahmoudimus",
            "https://mahmoudimus.com",
            "https://github.com/mahmoudimus/ida-sigmaker",
            "https://github.com/AceSLS",
            "https://github.com/OshidaBCF",
        ):
            self.assertIn(f'href="{url}"', links)
        self.assertIn("@AceSLS", links)
        self.assertIn("@OshidaBCF", links)
        self.assertIn("Shoutouts", text)
        self.assertNotIn("Tester", text)
        self.assertNotIn("Contribution", text)
        self.assertIn("Thanks for all the testing!", [label.text() for label in labels])
        self.assertIn(
            "Thanks for testing on large IDBs and themes!",
            [label.text() for label in labels],
        )
        self.assertIn("SIMD", text)
        self.assertTrue("Enabled" in text or "Unavailable" in text or "Disabled" in text)
        self.assertIn("SIMD", about.toolTip())
        box.findChild(W.QPushButton).click()
        self.assertFalse(box.isVisible())
        settings.click()
        self.ui._plugin._action_settings.assert_called_once_with()

    def test_literal_tooltip_for_symbol_names(self):
        name = "Box<b>bar</b> & baz"
        with patch.object(self.sm.idaapi, "get_func_name", return_value=name):
            self.ui._describe_address(0x1000)
        tree = self.ui._search_tree
        self.ui._add_row(tree, 0x1000, "0x1000", name, None)
        for text in (self.ui._source.toolTip(), tree.topLevelItem(0).toolTip(1)):
            label = self.ui._qt[0].QLabel(text)
            label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            label.setSelection(0, 6)
            self.assertEqual(label.selectedText(), name[:6])

    def test_editor_scope_tracks_original_segment_until_query_changes(self):
        sm, ui = self.sm, self.ui
        sm.idaapi.get_screen_ea.return_value = 0x5000
        with patch.object(sm.SignatureSearcher, "from_signature") as factory:
            search = factory.return_value.search
            search.return_value = sm.SearchResults([], "48 8B 01")
            ui._find_edited("48 8B 01", 0x1000)
            self.assertEqual(ui._tabs.currentIndex(), 1)
            search.assert_called_once_with(scope_ea=0x1000)
            ui.run_search(force=True)
            search.assert_called_with(scope_ea=0x1000)
            ui._search_edit.setText("90 CC 90")
            ui.run_search(force=True)
            search.assert_called_with(scope_ea=0x5000)
            ui._find_edited("48 8B 01", 0x1000)
            ui._find_edited("48 8B 01", None)
            self.assertEqual(ui._segment_only.text(), "Current segment only")
            search.assert_called_with(scope_ea=None)

    def test_remember_operands_preserves_existing_settings(self):
        sm, ui = self.sm, self.ui
        store = ui._plugin._settings_store
        store.save(sm.SigMakerSettings(scope_to_segment=True))
        self.assertFalse(store.load().show_operands)
        ui._remember_operands(True)
        restored = sm.SigMakerSettings.from_json(store.load().to_json())
        self.assertTrue(restored.show_operands)
        self.assertTrue(restored.scope_to_segment)

    def test_range_publication_keeps_input_and_history_unchanged(self):
        sm = self.sm
        plugin = sm.SigMakerPlugin()
        plugin._recent = sm.RecentSignatures()
        plugin._settings_store = sm.InMemorySettingsStore()
        result = sm.GeneratedSignature(sm.Signature([sm.SignatureByte(0x90, False)]))
        with patch.object(plugin, "_result_surface") as surface:
            plugin._publish_range(result, 0)
            call = surface.return_value.show_signature_result.call_args
            self.assertEqual(int(call.args[0].address), 0)
            self.assertTrue(call.kwargs["unchecked_range"])
        self.assertIsNone(result.address)
        self.assertFalse(plugin._recent.entries())

    def test_editor_partial_range_and_dialog_close(self):
        sm = self.sm
        with patch.object(sm.SigMakerDialog, "available", return_value=True):
            surface = sm.SigMakerDialog.show(self.ui._plugin)
        ui = surface._content
        settings = sm.SigMakerSettings(scope_to_segment=True)
        sig = sm.Signature(sm.SignatureByte(n, False) for n in range(6))
        partial = sm.GeneratedSignature(
            sig, sm.Match(0x1234), sm.GenerationStatus.PARTIAL_ON_CANCEL
        )
        surface.show_signature_result(partial, settings)
        editor = ui._editor
        self.assertIn("Partial", editor.status.text())
        self.assertTrue(ui._rows.isHidden())
        self.assertEqual(editor.text(), format(sig, "ida"))
        ui._recent_menu.menu().actions()[0].trigger()
        self.assertEqual(self.app.clipboard().text(), "AA BB CC")
        surface.show_signature_result(
            sm.GeneratedSignature(sig, sm.Match(0)), settings, unchecked_range=True
        )
        self.assertIn("Unchecked", editor.status.text())
        self.assertEqual(editor._scope, 0)
        editor.cells[0].click()
        self.assertTrue(editor._timer.isActive())
        surface._dialog.close()
        self.assertFalse(editor._timer.isActive())
        self.assertIsNone(sm.SigMakerDialog.shown())

    def test_generate_menu_hit_area(self):
        W, _, C = self.ui._qt
        button = self.ui._generate
        self.dialog.resize(720, 400)
        for label in ("From xrefs", "Generate at cursor", "Shortest unique in selection"):
            button.setText(label)
            self.app.processEvents()
            option = W.QStyleOptionToolButton()
            button.initStyleOption(option)
            menu = button.style().subControlRect(
                W.QStyle.ComplexControl.CC_ToolButton, option,
                W.QStyle.SubControl.SC_ToolButtonMenu, button,
            )
            self.assertTrue(button.rect().contains(menu))
            self.assertGreaterEqual(menu.width(), 22)
            self.assertLessEqual(abs(menu.center().y() - button.rect().center().y()), 1)
            self.assertGreaterEqual(button.width() - menu.width(), button.fontMetrics().horizontalAdvance(label) + 12)

        opened = []

        def close_menu():
            opened.append(True)
            C.QTimer.singleShot(0, button.menu().close)

        button.menu().aboutToShow.connect(close_menu)
        clicks = []
        button.clicked.connect(lambda: clicks.append(True))
        QTest.mouseClick(button, Qt.MouseButton.LeftButton, pos=menu.center())
        self.assertEqual(opened, [True])
        self.assertFalse(clicks)
        QTest.mouseClick(button, Qt.MouseButton.LeftButton, pos=button.rect().center())
        self.assertEqual(len(clicks), 1)
        self.assertEqual(opened, [True])

    def test_mapped_data_defaults_to_xrefs_unless_selected(self):
        api, ui = self.sm.idaapi, self.ui
        with (
            patch.object(
                api, "read_range_selection", return_value=(False, 0, 0)
            ) as selection,
            patch.object(api, "is_mapped", return_value=True) as mapped,
            patch.object(api, "is_data", return_value=True),
            patch.object(api, "is_code", return_value=False),
        ):
            ui._update_context()
            self.assertEqual(ui._generate.text(), "From xrefs")
            ui._generate.click()
            ui._plugin._action_create_xrefs.assert_called_once_with()
            selection.return_value = (True, 0, 8)
            ui._generate.click()
            ui._plugin._action_copy_selection.assert_called_once_with()
            selection.return_value = (False, 0, 0)
            mapped.return_value = False
            ui._generate.click()
            ui._plugin._action_create_cursor.assert_called_once_with()

    def test_floating_windows_reuse_and_close_independently(self):
        sm = self.sm
        plugin = self.ui._plugin
        window = sm if self.standalone else sm._window
        with patch.object(window, "_IDA_IS_IDAQ", return_value=True):
            main = sm.SigMakerDialog.show(plugin)
            search = sm.SigMakerSearchDialog.show(plugin)
            self.assertIs(sm.SigMakerDialog.show(plugin), main)
            self.assertIs(sm.SigMakerSearchDialog.show(plugin), search)
            self.assertIsNot(main, search)
            self.assertIsNone(search._content._tabs)
            search._dialog.close()
            self.assertIsNone(sm.SigMakerSearchDialog.shown())
            self.assertIs(sm.SigMakerDialog.shown(), main)
            replacement = sm.SigMakerSearchDialog.show(plugin)
            self.addCleanup(replacement._dialog.close)
            self.assertIsNot(replacement, search)
            main._dialog.close()
            self.app.processEvents()
            self.assertIsNone(sm.SigMakerDialog.shown())
            self.assertIs(sm.SigMakerSearchDialog.shown(), replacement)

    def test_empty_window_hides_history_and_grows_for_search(self):
        sm = self.sm
        self.ui._plugin._recent = sm.RecentSignatures()
        with patch.object(sm.SigMakerDialog, "available", return_value=True):
            surface = sm.SigMakerDialog.show(self.ui._plugin)
        self.addCleanup(surface._dialog.close)
        ui = surface._content
        self.assertTrue(ui._recent_tree.isHidden())
        self.assertTrue(ui._copy_button.isHidden())
        self.assertLess(surface._dialog.height(), 250)
        ui.focus_search()
        self.assertGreaterEqual(surface._dialog.height(), 350)

    def test_find_updates_only_completed_current_editor_counts(self):
        sm, ui = self.sm, self.ui
        sig = sm.Signature(sm.SignatureByte(n, False) for n in range(4))
        result = sm.GeneratedSignature(sig, sm.Match(0x1234))
        ui.show_signature_result(result, sm.SigMakerSettings(), unchecked_range=True)
        editor = ui._editor
        with patch.object(sm.SignatureSearcher, "from_signature") as factory:
            search = factory.return_value.search
            search.return_value = sm.SearchResults(
                [sm.Match(i) for i in range(3)], editor.text()
            )
            editor.find.click()
            self.assertIn("3 matches", editor.status.text())
            search.return_value = sm.SearchResults([sm.Match(0)], editor.text())
            editor.find.click()
            self.assertIn("1 match elsewhere", editor.status.text())

            def cancel(**kwargs):
                sm.UIServices.current().cancel_requested()
                return sm.SearchResults([sm.Match(0x1234)], editor.text())

            search.side_effect = cancel
            with sm.UIServices.use(sm.UIServices(cancel_requested=lambda: True)):
                editor.find.click()
            self.assertIn("cancel", ui._count_label.text().lower())
            self.assertNotIn("Unique", editor.status.text())

            def change_query(**kwargs):
                ui._search_edit.setText("90 90")
                return sm.SearchResults([sm.Match(0x1234)], editor.text())

            search.side_effect = change_query
            editor.find.click()
            self.assertNotIn("Unique", editor.status.text())
            self.assertEqual(ui._search_tree.topLevelItemCount(), 0)

    def test_primary_generation_uses_active_selection(self):
        sm, ui = self.sm, self.ui
        with patch.object(sm.idaapi, "read_range_selection", return_value=(True, 0, 8)):
            ui._update_context()
            ui._generate.click()
            ui._plugin._action_copy_selection.assert_called_once_with()
        with patch.object(
            sm.idaapi, "read_range_selection", return_value=(False, 0, 0)
        ):
            ui._update_context()
            ui._generate.click()
            ui._plugin._action_create_cursor.assert_called_once_with()

    def test_split_function_edits_and_actions_are_local_to_one_chunk(self):
        sm, ui = self.sm, self.ui
        settings = sm.SigMakerSettings(scope_to_segment=True)
        results = tuple(
            sm.GeneratedSignature(
                sm.Signature(sm.SignatureByte(n, False) for n in range(start, start + 6)),
                sm.Match(ea),
            )
            for start, ea in ((1, 0x3000), (10, 0x1000))
        )
        ui._auto_search_ok = True
        ui.show_function_chunks(results, settings)
        picker = ui._chunk_picker
        editor = ui._editor
        self.assertFalse(picker.isHidden())
        self.assertIn("Split function", ui._generation_context.text())
        self.assertIn("Entry", picker.itemText(0))
        self.assertIn("0x1000", picker.itemText(1))
        self.assertIn("6 bytes", picker.itemText(1))
        self.assertTrue(editor._timer.isActive())
        editor.cells[0].click()
        with patch.object(sm.idaapi, "get_func_name", side_effect={
            0x3000: "Original", 0x1000: "OtherOwner",
        }.__getitem__):
            picker.setCurrentIndex(1)
        self.assertEqual(ui._source.toolTip(), "Original")
        self.assertIn("0x1000", ui._source.text())
        self.assertIs(editor, ui._editor)
        self.assertEqual(editor._scope, 0x1000)
        self.assertNotIn("Unique", editor.status.text())
        editor.cells[1].click()
        tail = "0A ? 0C 0D 0E 0F"
        editor.copy.click()
        self.assertEqual(self.app.clipboard().text(), tail)
        with patch.object(ui, "_find_edited") as find:
            editor.find.click()
            find.assert_called_once_with(tail, 0x1000)
        picker.setCurrentIndex(0)
        self.assertEqual(editor.text(), "? 02 03 04 05 06")
        editor.undo.click()
        self.assertEqual(editor.text(), "01 02 03 04 05 06")
        picker.setCurrentIndex(1)
        self.assertEqual(editor.text(), tail)
        page = ui._project_page
        with (
            patch.object(ui._qt[0].QInputDialog, "getText", return_value=("Tail", True)),
            patch.object(page, "open"),
            patch.object(page, "database", return_value=page.key),
            patch.object(page, "append") as append,
        ):
            editor.add.click()
            append.assert_called_once_with("Tail", tail)
        ui._tabs.setCurrentIndex(0)
        ui.show_rows("Xrefs", [])
        self.assertTrue(picker.isHidden())
        self.assertTrue(ui._generation_context.isHidden())
        ui._auto_search_ok = False
        ui.show_function_chunks(results[:1], settings)
        self.assertTrue(picker.isHidden())
        self.assertEqual(ui._generation_context.text(), "Entire function")
        self.assertIn("Find matches", editor.status.text())
        ui.show_signature_result(results[0], settings, context="Shortest unique · +0x10")
        self.assertEqual(ui._generation_context.text(), "Shortest unique · +0x10")
        self.assertIn("Unique", editor.status.text())
        ui.show_signature_result(results[1], settings)
        self.assertTrue(ui._generation_context.isHidden())
        self.assertEqual(editor.text(), "0A 0B 0C 0D 0E 0F")

    def test_selection_menu_tracks_range_and_revalidates_before_dispatch(self):
        ui = self.ui
        menu = ui._generate.menu()
        modes = menu.actions()[:3]
        self.assertEqual([a.text() for a in modes], [
            "Entire selection", "Shortest unique in selection", "Unique from selection start",
        ])
        with patch.object(self.sm.idaapi, "read_range_selection", return_value=(True, 0, 4096)) as read:
            menu.aboutToShow.emit()
            self.assertEqual(ui._generate.text(), "Entire selection")
            self.assertIn("4,096 bytes", ui._source.text())
            self.assertIn("0xfff", ui._source.text())
            for action, handler in zip(modes, (
                ui._plugin._action_copy_selection,
                ui._plugin._action_shortest_selection,
                ui._plugin._action_selection_start,
            )):
                action.trigger()
                handler.assert_called_once_with()
                self.assertEqual(ui._generate.text(), action.text())
                self.assertEqual([a for a in modes if a.isChecked()], [action])
                ui._generate.click()
                self.assertEqual(handler.call_count, 2)
            read.return_value = (True, 1, 4097)
            ui._generate.click()
            self.assertEqual(ui._generate.text(), "Entire selection")
            self.assertEqual(ui._plugin._action_copy_selection.call_count, 3)
            read.return_value = (False, 0, 0)
            modes[1].trigger()
            self.assertEqual(ui._plugin._action_shortest_selection.call_count, 2)
            self.assertFalse(any(a.isEnabled() or a.isChecked() for a in modes))

    def test_find_edited_preserves_long_pattern(self):
        sm, ui = self.sm, self.ui
        sig = sm.Signature([sm.SignatureByte(0x90, False)] * 12000 + [sm.SignatureByte(0xCC, False)])
        text = format(sig, "ida")
        with patch.object(sm.SignatureSearcher, "from_signature") as factory:
            factory.return_value.search.return_value = sm.SearchResults([sm.Match(0)], text)
            ui.show_signature_result(
                sm.GeneratedSignature(sig, sm.Match(0)), sm.SigMakerSettings(), unchecked_range=True
            )
            self.assertIn("12,001 bytes", ui._source.text())
            self.assertIn("0x2ee0", ui._source.text())
            factory.assert_not_called()
            ui._editor.find.click()
            factory.assert_called_once_with(text)
            self.assertIn("Unique", ui._editor.status.text())

    def test_split_actions_and_xref_activation(self):
        ui = self.ui
        actions = ui._generate.menu().actions()[4:]
        for action, method in zip(
            actions,
            (
                "_action_create_cursor",
                "_action_create_function",
                "_action_function_entry",
                "_action_entire_function",
                "_action_create_xrefs",
            ),
        ):
            action.trigger()
            getattr(ui._plugin, method).assert_called_once_with()
        self.assertEqual([action.text() for action in actions], [
            "At cursor", "Shortest unique in function", "From function entry",
            "Entire function", "From cross-references",
        ])
        ui.show_rows("Xrefs", [(0x1200, "0x1200", "2 bytes", "AA CC")])
        ui._copy_button.click()
        self.assertEqual(self.app.clipboard().text(), "AA CC")
        QTest.keyClick(ui._result_tree, Qt.Key.Key_Return)
        self.sm.idaapi.jumpto.assert_called_once_with(0x1200)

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

    def test_qss_dark_theme_on_light_palette_stays_readable(self):
        W, G, _ = self.ui._qt
        orig_palette = self.app.palette()
        orig_sheet = self.app.styleSheet()
        light = G.QPalette(orig_palette)
        Role = G.QPalette.ColorRole
        light.setColor(Role.Window, G.QColor("#f0f0f0"))
        light.setColor(Role.WindowText, G.QColor("#000000"))
        light.setColor(Role.Base, G.QColor("#ffffff"))
        light.setColor(Role.AlternateBase, G.QColor("#f5f5f5"))
        light.setColor(Role.Text, G.QColor("#000000"))
        light.setColor(Role.Button, G.QColor("#e1e1e1"))
        light.setColor(Role.ButtonText, G.QColor("#000000"))
        light.setColor(Role.Mid, G.QColor("#a0a0a0"))
        light.setColor(Role.Midlight, G.QColor("#e3e3e3"))
        try:
            self.app.setPalette(light)
            self.app.setStyleSheet(
                "QWidget { background-color: #2b2b2b; color: #dcdcdc; }"
                "QPushButton { background-color: #3c3c3c; border: 1px solid #555; }"
                "QLabel { background: transparent; }"
            )
            dialog = W.QDialog()
            content = self.sm.SigMakerContent(self.ui._plugin)
            content.build(dialog)
            self.assertTrue(content._theme.dark)
            self.assertTrue(content._theme.mismatched)
            self.assertEqual(self.app.palette().color(Role.Base).name(), "#ffffff")

            content.show_rows(
                "Xref signatures",
                [
                    (0x1000, "0x1000", "16 bytes", "48 8B 01"),
                    (0x1020, "0x1020", "18 bytes", "48 8B 02"),
                    (0x1040, "0x1040", "20 bytes", "48 8B 03"),
                ],
            )
            dialog.resize(680, 420)
            dialog.show()
            self.app.processEvents()

            # Check tree alternating rows stay dark instead of white.
            tree = content._result_tree
            tree_img = tree.viewport().grab().toImage()
            for row in range(3):
                rect = tree.visualItemRect(tree.topLevelItem(row))
                bg = tree_img.pixelColor(tree.viewport().width() - 10, rect.center().y())
                self.assertLess(bg.lightness(), 128, f"row {row} rendered {bg.name()}")

            # Check corner QToolButtons and Generate split button stay dark.
            for button in (
                *content._tabs.cornerWidget().findChildren(W.QToolButton),
                content._generate,
            ):
                sheet = button.styleSheet()
                self.assertNotIn("palette(button)", sheet)
                self.assertLess(G.QColor(content._theme.button).lightness(), 128)

            # Switch to Project empty state and verify card background is dark.
            content._tabs.setCurrentIndex(2)
            self.app.processEvents()
            panel = content._project_page.choices
            self.assertNotIn("palette(base)", panel.styleSheet())
            panel_img = panel.grab().toImage()
            self.assertLess(panel_img.pixelColor(6, 6).lightness(), 128)
            dialog.close()
        finally:
            self.app.setStyleSheet(orig_sheet)
            self.app.setPalette(orig_palette)

    def test_dark_palette_with_light_alternate_base_keeps_dark_rows(self):
        W, G, _ = self.ui._qt
        orig_palette = self.app.palette()
        orig_sheet = self.app.styleSheet()
        dark = G.QPalette(orig_palette)
        Role = G.QPalette.ColorRole
        dark.setColor(Role.Window, G.QColor("#363636"))
        dark.setColor(Role.WindowText, G.QColor("#dddddd"))
        dark.setColor(Role.Base, G.QColor("#2d2d2d"))
        dark.setColor(Role.AlternateBase, G.QColor("#f5f5f5"))
        dark.setColor(Role.Text, G.QColor("#dddddd"))
        dark.setColor(Role.Button, G.QColor("#363636"))
        dark.setColor(Role.ButtonText, G.QColor("#dddddd"))
        try:
            self.app.setStyleSheet("")
            self.app.setPalette(dark)
            dialog = W.QDialog()
            content = self.sm.SigMakerContent(self.ui._plugin)
            content.build(dialog)
            self.assertTrue(content._theme.dark)
            self.assertFalse(content._theme.mismatched)
            self.assertTrue(content._theme.alt_mismatch)
            self.assertIn("alternate-background-color:", content._result_tree.styleSheet())
            self.assertLess(G.QColor(content._theme.alt_base).lightness(), 128)
            dialog.close()
        finally:
            self.app.setStyleSheet(orig_sheet)
            self.app.setPalette(orig_palette)

    def test_settings_dialog_persists_on_ok_and_discards_on_cancel(self):
        sm = self.sm
        W = self.ui._qt[0]
        original = sm.WildcardPolicy(frozenset({1}))
        edited = sm.WildcardPolicy(frozenset({3}), True, True)

        for accepted in (False, True):
            store = sm.InMemorySettingsStore()
            before = store.load()
            with sm.WildcardPolicy.use(original), patch.object(
                sm.WildcardOperandsDialog, "edit", return_value=edited
            ):
                instance = sm.SettingsDialog(store, parent=self.dialog)
                instance.scope_segment.setChecked(True)
                instance.project_cache.setValue(512)
                instance.format_buttons[sm.SignatureType.x64Dbg].setChecked(True)
                instance.operand_types.click()
                if accepted:
                    instance.save()
                self.assertEqual(
                    store.load().project_cache_mib, 512 if accepted else before.project_cache_mib
                )
                self.assertEqual(
                    store.load().scope_to_segment, True if accepted else before.scope_to_segment
                )
                self.assertEqual(
                    store.load().preferred_format,
                    sm.SignatureType.x64Dbg if accepted else before.preferred_format,
                )
                if accepted:
                    self.assertEqual(store.load().operand_policy(), edited)
                    self.assertEqual(sm.WildcardPolicy.current(), edited)
                else:
                    self.assertEqual(store.load(), before)
                    self.assertEqual(sm.WildcardPolicy.current(), original)

        # Verify edit() uses dialog buttons cleanly for both Cancel and OK.
        store = sm.InMemorySettingsStore()
        with patch.object(W.QDialog, "exec", return_value=int(W.QDialog.DialogCode.Accepted)):
            self.assertTrue(sm.SettingsDialog.edit(store, parent=self.dialog))
        with patch.object(W.QDialog, "exec", return_value=int(W.QDialog.DialogCode.Rejected)):
            self.assertFalse(sm.SettingsDialog.edit(store, parent=self.dialog))

    def test_wildcard_operands_dialog_is_two_column_and_preserves_cancel(self):
        sm = self.sm
        W = self.ui._qt[0]
        initial = sm.WildcardPolicy(frozenset({1, 20}))
        with patch.object(sm.idaapi, "ph_get_id", return_value=sm.idaapi.PLFM_386):
            instance = sm.WildcardOperandsDialog(initial, parent=self.dialog)
            grid = instance.dialog.findChild(W.QGridLayout)
            self.assertEqual(grid.columnCount(), 2)
            self.assertEqual(grid.rowCount(), 9)
            self.assertEqual(len(instance.checks), 16)
            self.assertIsNone(instance.a64_offsets)
            instance.checks[1].setChecked(False)
            instance.checks[13].setChecked(True)
            self.assertEqual(instance.policy().allowed_types, frozenset({13, 20}))
            instance.dialog.setParent(None)

        with patch.object(
            sm.idaapi, "ph_get_id", return_value=sm.idaapi.PLFM_ARM
        ), patch.object(sm.idaapi, "inf_is_64bit", return_value=True):
            instance = sm.WildcardOperandsDialog(initial, parent=self.dialog)
            grid = instance.dialog.findChild(W.QGridLayout)
            self.assertEqual(grid.columnCount(), 2)
            self.assertEqual(grid.rowCount(), 7)
            self.assertIsNotNone(instance.a64_offsets)
            self.assertIsNotNone(instance.a64_registers)
            instance.a64_offsets.setChecked(True)
            self.assertTrue(instance.policy().aarch64_struct_offsets)
            instance.dialog.setParent(None)

        with patch.object(
            W.QDialog, "exec", return_value=int(W.QDialog.DialogCode.Rejected)
        ):
            self.assertEqual(
                sm.WildcardOperandsDialog.edit(initial, parent=self.dialog), initial
            )

    def test_settings_dialog_shows_simd_status_and_handles_qss_dark_theme(self):
        sm = self.sm
        W, G, _ = self.ui._qt
        store = sm.InMemorySettingsStore()
        states = (
            (sm._Speedups(module=object()), "SIMD speedups enabled"),
            (sm._Speedups(), "SIMD speedups unavailable"),
            (sm._Speedups(diagnostic="stale wheel"), "SIMD speedups disabled"),
        )
        for state, expected in states:
            with sm._Speedups.use(state):
                instance = sm.SettingsDialog(store, parent=self.dialog)
                self.assertIn(sm.PLUGIN_VERSION, instance.status_label.text())
                self.assertIn(expected, instance.status_label.text())
                if state.diagnostic:
                    self.assertIn(state.diagnostic, instance.status_label.toolTip())

        orig_palette = self.app.palette()
        orig_sheet = self.app.styleSheet()
        light = G.QPalette(orig_palette)
        Role = G.QPalette.ColorRole
        light.setColor(Role.Window, G.QColor("#f0f0f0"))
        light.setColor(Role.WindowText, G.QColor("#000000"))
        light.setColor(Role.Base, G.QColor("#ffffff"))
        light.setColor(Role.Button, G.QColor("#e1e1e1"))
        light.setColor(Role.ButtonText, G.QColor("#000000"))
        try:
            self.app.setPalette(light)
            self.app.setStyleSheet("QWidget { background-color: #2b2b2b; color: #dcdcdc; }")
            instance = sm.SettingsDialog(store, parent=self.dialog)
            instance.dialog.show()
            self.app.processEvents()
            img = instance.dialog.grab().toImage()
            self.assertLess(img.pixelColor(10, 10).lightness(), 128)
            self.assertIn("QSpinBox", instance.dialog.styleSheet())
            instance.dialog.close()
            self.app.processEvents()
        finally:
            self.app.setStyleSheet(orig_sheet)
            self.app.setPalette(orig_palette)


class StandaloneQtTests(QtTests):
    standalone = True


if __name__ == "__main__":
    unittest.main()
