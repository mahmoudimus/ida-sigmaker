"""Offscreen Project interaction checks with a simulated IDA database."""

import tempfile
import threading
import unittest
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from tests import unit_test_qt as qt


@unittest.skipIf(qt.QApplication is None, "requires PySide6 or PyQt5")
class ProjectTests(unittest.TestCase):
    standalone = False
    setUpClass = classmethod(qt.QtTests.setUpClass.__func__)

    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        sm = self.sm
        self.project_ui = sm if self.standalone else sm._project_ui
        self.path = stack.enter_context(
            patch.object(self.project_ui, "_project_idb_path", return_value="current.i64")
        )
        self.load = stack.enter_context(
            patch.object(self.project_ui, "_load_idb_project", return_value=None)
        )
        self.save = stack.enter_context(patch.object(self.project_ui, "_save_idb_project"))
        stack.enter_context(patch.object(self.project_ui, "_project_python", return_value="python"))
        stack.enter_context(
            patch.object(self.project_ui, "_project_context", return_value=("current", "x64"))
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
            patch.object(sm, "_resolve_project", side_effect=AssertionError("sync"))
        )
        self.revision = stack.enter_context(
            patch.object(sm.idaapi, "inf_get_database_change_count", return_value=1)
        )

        class IDBHooks:
            hook = Mock(return_value=True)
            unhook = Mock(return_value=True)
            byte_patched = Mock()
            closebase = Mock()

        class IDPHooks:
            hook = Mock(return_value=True)
            unhook = Mock(return_value=True)
            ev_replaying_undo = Mock(return_value=0)
            ev_ending_undo = Mock(return_value=0)

        self.hooks = IDBHooks
        self.undo_hooks = IDPHooks
        stack.enter_context(
            patch.multiple(sm.idaapi, IDB_Hooks=IDBHooks, IDP_Hooks=IDPHooks)
        )
        self.debugger = stack.enter_context(
            patch.object(sm.idaapi, "is_debugger_on", return_value=False)
        )
        self.data = data = bytearray.fromhex("AA BB CC DD")
        self.read = Mock(side_effect=lambda ea, size: data[ea - 256 : ea - 256 + size])
        for name, value in {
            "get_first_seg": lambda: SimpleNamespace(start_ea=256, end_ea=260),
            "get_next_seg": lambda ea: None,
            "get_bytes": self.read,
            "get_full_flags": lambda ea: ea,
            "is_mapped": lambda ea: True,
            "is_tail": lambda flags: False,
            "is_uname": lambda name: True,
            "get_name_ea": lambda ea, name: sm.idaapi.BADADDR,
            "get_name": lambda ea: "old",
            "has_user_name": lambda flags: flags == 258,
        }.items():
            stack.enter_context(patch.object(sm.idaapi, name, value))
        qt.QtTests.setUp(self)
        # Dispose the dialog and its hooked receiver on the GUI thread before
        # restoring the mock IDA modules or constructing the next window.
        core = self.ui._qt[2]
        stack.callback(self.app.sendPostedEvents, None, core.QEvent.Type.DeferredDelete)
        stack.callback(self.dialog.deleteLater)
        self.load.assert_not_called()
        self.ui._tabs.setCurrentIndex(2)
        self.page = self.ui._project_page

    def wait_until(self, ready):
        for _ in range(400):
            if ready():
                return
            qt.QTest.qWait(5)
        self.fail(f"Project operation timed out: {self.page.note.text()}")

    def finish(self):
        self.wait_until(lambda: self.page.job is None and self.page.stop is None)

    def resolve(self, project=None):
        self.page.set_project(project or self.project)
        self.finish()
        self.assertIs(self.page.project, project or self.project, self.page.note.text())
        return [row.matches for row in self.page.rows]

    def test_import_group_edges_and_spacing(self):
        page = self.page
        self.dialog.resize(660, 400)
        self.dialog.grab()
        buttons = [page.from_db, page.from_json, page.table]
        self.assertIsInstance(page.choices, self.ui._qt[0].QFrame)
        self.assertEqual(len({b.geometry().right() for b in buttons}), 1)
        self.assertEqual(len({b.width() for b in buttons}), 1)
        for button in buttons:
            self.assertTrue(button.isVisible())
            self.assertIs(button.parentWidget(), page.choices)
            self.assertGreaterEqual(page.choices.width() - button.geometry().right(), 10)
        self.assertGreaterEqual(buttons[0].y(), 10)
        self.assertGreaterEqual(page.choices.height() - buttons[-1].geometry().bottom(), 10)
        self.resolve()
        self.assertTrue(all(b.isVisible() for b in buttons))

    def test_empty_project_has_no_rename_review(self):
        self.resolve(self.sm._SignatureProject("Empty", "old", "x64", ()))
        self.assertFalse(self.page.review.isEnabled())
        self.resolve()
        self.assertTrue(self.page.review.isEnabled())

    def function_review(self):
        page = self.page
        self.resolve()
        page.review.click()
        self.finish()
        self.assertTrue(page.matched_button.isChecked())
        page.override.click()
        func = SimpleNamespace(start_ea=0xF0, end_ea=0x102, flags=0)

        def lookup(ea):
            return func if func.start_ea <= ea < func.end_ea else None

        for name, value in {
            "get_func": lookup,
            "get_fchunk": lookup,
            "is_func_tail": lambda chunk: False,
            "get_name": lambda ea: f"sub_{ea:X}",
        }.items():
            context = patch.object(self.sm.idaapi, name, value)
            context.start()
            self.addCleanup(context.stop)
        page.function_button.click()
        self.finish()
        self.assertTrue(page.function_button.isChecked(), page.note.text())
        self.assertEqual(page.selected(), [])
        self.assertFalse(page.override.isChecked())
        self.assertFalse(page.apply.isEnabled())

    def test_function_review_details_cancel_and_restore(self):
        page = self.page
        self.function_review()
        self.assertEqual([page.tree.headerItem().text(i) for i in range(5)],
                         ["Proposed name", "Match", "Rename at", "Current name", "Decision"])
        first, second = (page.tree.topLevelItem(i) for i in range(2))
        self.assertEqual([first.text(i) for i in range(1, 4)], ["0x100", "0xF0", "sub_F0"])
        self.assertIn("+0x10", page.explanation.text())
        page.tree.setCurrentItem(second)
        self.assertEqual(second.text(2), "—")
        self.assertIn("No containing function", page.explanation.text())
        page.matched_button.click()
        page.cancel.click()
        self.assertTrue(page.function_button.isChecked())
        self.assertIs(first, page.tree.topLevelItem(0))
        page.matched_button.click()
        self.finish()
        self.assertEqual(page.selected(), [])
        self.assertEqual(page.tree.topLevelItem(0).text(2), "0x100")
        page.function_button.click()
        self.finish()
        page.cancel.click()
        self.assertFalse(page.function_button.isVisible())
        self.assertFalse(any(row.function for row in page.rows))
        page.review.click()
        self.finish()
        self.assertTrue(page.matched_button.isChecked())
        self.assertEqual(page.selected(), [0])

    def test_dense_project_keeps_decision_visible_with_long_names(self):
        page = self.page
        self.dialog.resize(790, 450)
        self.resolve()
        items = [page.make_item(row, False) for row in page.rows]
        for item in items:
            item.setText(0, "LongSymbol" * 8)
            item.setText(2, "ExistingSymbol" * 8)
        page.render_rows(items)
        self.dialog.grab()
        self.assertLessEqual(page.widget.layout().spacing(), 5)
        self.assertEqual(page.tree.horizontalScrollBar().maximum(), 0)
        self.assertGreaterEqual(page.tree.columnWidth(4), 100)

    def test_project_fits_wide_scrollbar(self):
        page = self.page
        self.dialog.resize(790, 450)
        self.resolve()
        tree = page.tree
        tree.verticalScrollBar().setStyleSheet("QScrollBar:vertical { width: 24px; }")
        items = [page.make_item(page.rows[0], False) for _ in range(36)]
        for item in items:
            item.setText(0, "LongSymbol" * 8)
            item.setText(2, "ExistingSymbol" * 8)
        page.render_rows(items)
        self.app.processEvents()
        self.dialog.grab()
        self.assertGreater(tree.verticalScrollBar().width(), 16)
        self.assertTrue(tree.verticalScrollBar().isVisible())
        self.assertEqual(tree.horizontalScrollBar().maximum(), 0)
        self.assertGreaterEqual(tree.columnWidth(4), 100)
        tree.setColumnWidth(0, tree.viewport().width())
        self.wait_until(tree.horizontalScrollBar().isVisible)

    def test_compact_review_details(self):
        page = self.page
        self.dialog.resize(790, 450)
        self.function_review()
        page.explanation.setText("No rename · Already named.")
        self.dialog.grab()
        lines = page.summary.height() + page.explanation.height()
        self.assertLessEqual(page.card.height() - lines, 10)
        self.assertGreaterEqual(page.summary.height(), page.summary.fontMetrics().height())
        self.assertGreaterEqual(page.explanation.height(), page.explanation.fontMetrics().height())

    def test_review_row_padding_and_detail_card(self):
        page = self.page
        self.dialog.resize(720, 440)
        self.function_review()
        self.dialog.grab()
        first = page.tree.topLevelItem(0)
        height = page.tree.visualItemRect(first).height()
        text_height = max(page.tree.fontMetrics().height(), self.ui._qt[1].QFontMetrics(first.font(0)).height())
        self.assertGreaterEqual(height, text_height)
        self.assertLessEqual(height, max(text_height, page.tree.style().pixelMetric(
            self.ui._qt[0].QStyle.PixelMetric.PM_IndicatorHeight
        )) + 5)
        self.assertEqual(page.summary.text(), "first  ·  0x100 → 0xF0")
        self.assertEqual(page.card.geometry().left(), page.pattern.geometry().left())
        self.assertEqual(page.card.geometry().right(), page.pattern.geometry().right())
        self.assertGreaterEqual(page.tree.viewport().height(), height * 2)
        self.assertTrue(page.apply.isVisible())
        qt.QTest.mouseClick(page.tree.viewport(), qt.Qt.MouseButton.LeftButton,
                            pos=page.tree.visualItemRect(first).topLeft()
                            + self.ui._qt[2].QPoint(11, height // 2))
        self.assertEqual(page.selected(), [0])
        page.tree.setCurrentItem(page.tree.topLevelItem(1))
        self.assertIn("second", page.summary.text())
        self.assertNotIn("0xF0", page.summary.text())

    def test_function_review_preflights_keep_destination(self):
        page = self.page
        self.function_review()
        page.tree.topLevelItem(0).setCheckState(0, qt.Qt.CheckState.Checked)
        with patch.object(page, "show_script") as script:
            page.script.click()
            self.finish()
            self.assertEqual(script.call_args.args[1][0].rename_ea, 0xF0)
        with patch.object(self.project_ui, "_apply_project_renames", return_value="Done") as apply:
            page.apply.click()
            self.finish()
            self.assertEqual(apply.call_args.kwargs["verified_rows"][0].rename_ea, 0xF0)
        self.assertEqual(page.rows[0].rename_ea, 0x100)

    def test_project_help_explains_the_workflow_without_changing_state(self):
        W = self.ui._qt[0]
        page = self.page
        for project in (None, self.project):
            if project:
                self.resolve(project)
            button = page.project_help
            self.assertTrue(button.isVisible())
            self.assertFalse(button.icon().isNull())
            self.assertEqual(button.accessibleName(), "Project help")
            self.assertIn("builds", button.toolTip())
            button.click()
            box = W.QApplication.activeModalWidget()
            self.assertEqual(box.windowTitle(), "Project help")
            guide = box.findChild(W.QLabel)
            self.assertGreaterEqual(guide.minimumHeight(), guide.heightForWidth(guide.minimumWidth()))
            text = guide.text()
            for phrase in ("named signatures", "Add to project", "Save to IDB",
                           "Export JSON", "Import into session", "Review renames",
                           "matched address", "Apply"):
                self.assertIn(phrase, text)
            box.reject()
            self.assertIs(page.project, project)
            self.save.assert_not_called()
            self.sm.idaapi.set_name.assert_not_called()

    def test_project_help_animates_only_while_visible(self):
        _, G, _ = self.ui._qt
        button = self.page.project_help
        movie = button.findChild(G.QMovie)
        self.assertIsNotNone(movie)
        self.assertEqual(movie.frameCount(), 4)
        self.assertEqual(movie.currentPixmap().width(), 16)
        key = button.icon().cacheKey()
        self.wait_until(lambda: button.icon().cacheKey() != key)
        self.ui._tabs.setCurrentIndex(0)
        self.assertEqual(movie.state(), G.QMovie.MovieState.NotRunning)
        self.ui._tabs.setCurrentIndex(2)
        self.assertEqual(movie.state(), G.QMovie.MovieState.Running)

    def test_project_guidance_follows_the_workflow(self):
        page = self.page
        self.assertIn("Add to project", page.empty.text())
        with self.assertRaisesRegex(ValueError, "name"):
            page.append("  ", "AA BB")
        self.resolve()
        page.review.click()
        self.finish()
        self.assertIn("Apply", page.note.text())

    def test_literal_tooltip_during_import_preview(self):
        name = "Box<b>item</b> & value"
        project = self.sm._SignatureProject("Test", name, "x64", self.project.entries)
        with patch.object(self.sm.idaapi, "get_name", return_value=name):
            self.page.preview(project)
            self.finish()
        self.assertIsNone(self.page.project)
        self.assertIs(self.page.incoming, project)
        for text in (self.page.title.toolTip(), self.page.tree.topLevelItem(0).toolTip(2)):
            self.assertIn("Box&lt;b&gt;item&lt;/b&gt; &amp; value", text)

    def test_name_help_tracks_selection_and_never_interprets_markup(self):
        W, G, C = self.ui._qt
        page, api = self.page, self.sm.idaapi
        name = '<img src="file:///x">::Tick'
        project = self.sm._SignatureProject(
            "Test", "old", "x64",
            (self.sm._ProjectEntry(name, "AA BB"), self.project.entries[1]),
        )
        with patch.object(api, "is_uname", side_effect=lambda s: s != name):
            self.resolve(project)
        self.assertTrue(page.name_help.isVisible())
        self.assertNotIn("<img", page.tree.topLevelItem(0).toolTip(0))
        with tempfile.TemporaryDirectory() as root, patch.object(
            api, "get_user_idadir", return_value=root
        ), patch.object(G.QDesktopServices, "openUrl", return_value=True) as launch:
            for have_cfg in (False, True):
                target = Path(root)
                if have_cfg:
                    target = target / "cfg"
                    target.mkdir()
                with patch.object(api, "is_ident_cp", side_effect=lambda cp: cp != ord(":")):
                    page.name_help.click()
                box = W.QApplication.activeModalWidget()
                self.assertEqual(box.findChild(W.QLineEdit).text(), name)
                labels = box.findChildren(W.QLabel)
                self.assertTrue(all(label.textFormat() == C.Qt.TextFormat.PlainText for label in labels))
                text = " ".join(label.text() for label in labels)
                self.assertIn("ida.cfg", text)
                self.assertIn("IDA disallows ':' (U+003A).", text)
                self.assertIn("SigMaker never edits this file.", text)
                buttons = {b.text(): b for b in box.findChildren(W.QPushButton)}
                buttons["Open folder"].click()
                self.assertEqual(Path(launch.call_args.args[0].toLocalFile()), target)
                buttons["Documentation"].click()
                self.assertTrue(launch.call_args.args[0].toString().startswith("https://docs.hex-rays.com/"))
                self.assertFalse((target / "ida.cfg").exists())
                box.reject()
        with patch.object(api, "is_ident_cp", None):
            page.name_help.click()
            box = W.QApplication.activeModalWidget()
            self.assertFalse(any("U+" in label.text() for label in box.findChildren(W.QLabel)))
            box.reject()
        page.tree.setCurrentItem(page.tree.topLevelItem(1))
        self.assertFalse(page.name_help.isVisible())
        page.tree.setCurrentItem(page.tree.topLevelItem(0))
        self.assertTrue(page.name_help.isVisible())
        self.resolve()
        self.assertFalse(page.name_help.isVisible())

    def test_reserved_name_help_does_not_suggest_configuration_changes(self):
        W = self.ui._qt[0]
        with patch.object(self.sm.idaapi, "is_uname", return_value=False):
            self.resolve()
        with patch.object(self.sm.idaapi, "is_ident_cp", return_value=True):
            self.page.name_help.click()
        box = W.QApplication.activeModalWidget()
        text = " ".join(label.text() for label in box.findChildren(W.QLabel))
        box.reject()
        self.assertIn("reserve", text)
        self.assertNotIn("ida.cfg", text)
        self.assertGreaterEqual(box.minimumWidth(), 60 * box.fontMetrics().averageCharWidth())

    def test_footer_tracks_pattern_edges_through_import_and_review(self):
        page = self.page

        def check_edges(left, right):
            self.dialog.grab()
            self.assertTrue(left.isVisible() and right.isVisible())
            self.assertEqual(left.geometry().left(), page.pattern.geometry().left())
            self.assertEqual(right.geometry().right(), page.pattern.geometry().right())

        self.dialog.resize(720, 440)
        page.preview(self.project)
        self.finish()
        check_edges(page.cancel, page.accept)
        page.accept.click()
        check_edges(page.save, page.review)
        page.review.click()
        self.finish()
        check_edges(page.cancel, page.apply)
        self.dialog.resize(960, 500)
        page.cancel.click()
        check_edges(page.save, page.review)

    def test_warm_snapshot_recomputes_overlap_and_names(self):
        sm = self.sm
        self.assertIsNone(self.page.cache.snapshot)
        self.hooks.hook.assert_not_called()
        with patch.object(sm, "_PROJECT_SNAPSHOT_SIZE", 2):
            self.assertEqual(self.resolve(), [(256,), (258,)])
            self.assertEqual(self.read.call_count, 2)
            self.assertTrue(
                all(
                    isinstance(b, bytes)
                    for b in self.page.cache.snapshot.blocks.values()
                )
            )
            longer = sm._SignatureProject.from_table("fresh = AA ? CC DD")
            with patch.object(sm.idaapi, "get_name", return_value="fresh"):
                self.assertEqual(self.resolve(longer), [(256,)])
                self.assertEqual(self.page.rows[0].reason, "Already named")
        self.assertEqual(self.read.call_count, 2)
        self.hooks.hook.assert_called_once()

    def test_early_ambiguity_does_not_publish_partial_snapshot(self):
        self.data[:2] = b"\xaa\xaa"
        with patch.object(self.sm, "_PROJECT_SNAPSHOT_SIZE", 2):
            short = self.sm._SignatureProject.from_table("common = AA")
            self.assertEqual(self.resolve(short), [(256, 257)])
            self.assertEqual(self.read.call_count, 1)
            self.assertIsNone(self.page.cache.snapshot)
            self.assertEqual(self.resolve(), [(), (258,)])
            self.assertEqual(self.read.call_count, 3)

    def test_counter_and_segment_changes_reject_old_bytes(self):
        self.resolve()
        self.data[0] = 0
        self.revision.return_value += 1
        self.assertEqual(self.resolve(), [(), (258,)])
        self.assertEqual(self.read.call_count, 2)
        # The second segment now starts after a gap, without a counter bump.
        sm = self.sm
        part = SimpleNamespace(start_ea=259, end_ea=260)
        with (
            patch.object(
                sm.idaapi,
                "get_first_seg",
                return_value=SimpleNamespace(start_ea=256, end_ea=258),
            ),
            patch.object(
                sm.idaapi, "get_next_seg", lambda ea: part if ea == 256 else None
            ),
        ):
            self.assertEqual(self.resolve(), [(), ()])
            reads = self.read.call_count
            self.assertEqual(self.resolve(), [(), ()])
            self.assertEqual(self.read.call_count, reads)

    def test_hook_switch_and_close_discard_snapshot(self):
        self.resolve()
        self.assertIsNotNone(self.page.cache.snapshot)
        self.page.cache.database_hooks.byte_patched(256, 0xAA)
        self.assertIsNone(self.page.cache.snapshot)
        self.data[0] = 0
        self.assertEqual(self.resolve(), [(), (258,)])
        self.page.cache.undo_hooks.ev_ending_undo()
        self.assertIsNone(self.page.cache.snapshot)
        self.resolve()
        self.path.return_value = "new.i64"
        self.page.open()
        self.assertIsNone(self.page.cache.snapshot)
        self.resolve()
        self.page.cache.database_hooks.closebase()
        self.assertIsNone(self.page.cache.snapshot)
        self.dialog.close()
        self.assertEqual(self.hooks.hook.call_count, self.hooks.unhook.call_count)
        self.assertEqual(
            self.undo_hooks.hook.call_count, self.undo_hooks.unhook.call_count
        )

    def change_cache_limit(self, limit):
        sm = self.sm

        def edit(store, parent=None):
            store.save(sm.SigMakerSettings(project_cache_mib=limit))
            return True

        with patch.object(sm, "SettingsDialog", SimpleNamespace(edit=edit)), patch.object(
            sm.SigMakerDialog, "shown", return_value=SimpleNamespace(_content=self.ui, _dialog=None)
        ):
            sm.SigMakerPlugin._action_settings(self.ui._plugin)

    def test_cache_limit_counts_segment_bytes_in_mib(self):
        self.data.extend(bytes(2 * 1024**2 - len(self.data)))
        segment = SimpleNamespace(start_ea=256, end_ea=256 + len(self.data))
        with patch.object(self.sm.idaapi, "get_first_seg", return_value=segment):
            self.change_cache_limit(2)
            self.resolve()
            snapshot = self.page.cache.snapshot
            self.assertIsNotNone(snapshot)
            self.change_cache_limit(4)
            self.assertIs(self.page.cache.snapshot, snapshot)
            self.change_cache_limit(1)
            self.assertIsNone(self.page.cache.snapshot)
            self.resolve()
            self.assertIsNone(self.page.cache.snapshot)

    def test_limit_change_evicts_and_prevents_late_publication(self):
        self.resolve()
        self.assertIsNotNone(self.page.cache.snapshot)
        self.page.refresh()
        self.change_cache_limit(0)
        self.assertIsNone(self.page.cache.snapshot)
        self.finish()
        self.assertIsNone(self.page.cache.snapshot)
        self.assertEqual(len(self.page.rows), 2)
        self.resolve()
        self.assertIsNone(self.page.cache.snapshot)
        self.change_cache_limit(256)
        self.resolve()
        self.assertIsNotNone(self.page.cache.snapshot)

    def test_disabled_cache_streams_without_stale_results(self):
        self.change_cache_limit(0)
        self.resolve()
        self.assertIsNone(self.page.cache.snapshot)
        self.change_cache_limit(128)
        self.resolve()
        self.debugger.return_value = True
        self.data[0] = 0
        self.assertEqual(self.resolve(), [(), (258,)])
        self.assertIsNone(self.page.cache.snapshot)
        self.debugger.return_value = False
        self.revision.return_value = None
        self.resolve()
        self.assertIsNone(self.page.cache.snapshot)
        self.assertEqual(self.read.call_count, 4)

    def test_missing_undo_callback_disables_cache(self):
        del self.undo_hooks.ev_ending_undo
        self.resolve()
        self.data[0] = 0
        self.assertEqual(self.resolve(), [(), (258,)])
        self.assertEqual(self.read.call_count, 2)
        self.assertIsNone(self.page.cache.snapshot)

    def test_failed_hook_disables_cache(self):
        self.undo_hooks.hook.return_value = False
        self.resolve()
        self.resolve()
        self.assertEqual(self.read.call_count, 2)
        self.assertIsNone(self.page.cache.snapshot)
        self.assertEqual(self.hooks.hook.call_count, self.hooks.unhook.call_count)

    def test_hook_during_warm_scan_blocks_publication(self):
        self.resolve()
        previous = self.page.rows
        self.page.refresh()
        self.page.cache.database_hooks.byte_patched(256, 0xAA)
        self.finish()
        self.assertIs(self.page.rows, previous)
        self.assertIsNone(self.page.cache.snapshot)

    def test_rename_and_script_preflight_always_read_fresh(self):
        for action in (self.page.apply, self.page.script):
            with self.subTest(action=action.text()):
                self.resolve()
                self.page.review.click()
                self.finish()
                self.assertIsNotNone(self.page.cache.snapshot)
                with (
                    patch.object(
                        self.sm.idaapi, "get_bytes", return_value=bytes(4)
                    ) as read,
                    patch.object(self.sm.idaapi, "set_name") as rename,
                    patch.object(self.ui._qt[0].QDialog, "exec") as dialog,
                ):
                    action.click()
                    self.finish()
                    read.assert_called()
                    rename.assert_not_called()
                    dialog.assert_not_called()
                    self.assertIn("changed", self.page.note.text())

    def test_worker_only_scans_snapshots(self):
        sm, page = self.sm, self.page
        main = threading.get_ident()
        scans = []
        host = set()

        def record(name, function):
            def traced(*args):
                host.add((name, threading.get_ident()))
                return function(*args)

            return traced

        scan = sm._ProjectScan.scan

        def traced_scan(*args):
            scans.append(threading.get_ident())
            yield from scan(*args)

        with ExitStack() as stack:
            stack.enter_context(patch.object(sm._ProjectScan, "scan", traced_scan))
            for obj, name in (
                (sm.idaapi, "get_bytes"),
                (sm.idaapi, "get_name"),
                (page, "make_item"),
            ):
                traced = record(name, getattr(obj, name))
                stack.enter_context(patch.object(obj, name, traced))
            page.preview(self.project)
            self.finish()
        self.assertEqual([r.matches for r in page.rows], [(256,), (258,)])
        self.assertEqual(len(scans), 2)
        self.assertNotIn(main, scans)
        self.assertEqual(
            host, {(n, main) for n in ("get_bytes", "get_name", "make_item")}
        )

    def test_cancel_running_scan_ignores_late_result_during_replacement(self):
        page = self.page
        entered = threading.Event()
        release = threading.Event()
        stopped = threading.Event()
        resumed = []
        scan = self.sm._ProjectScan.scan

        def paused_scan(*args):
            if not entered.is_set():
                entered.set()
                try:
                    release.wait(2)
                    yield "Late progress"
                    resumed.append(True)
                finally:
                    stopped.set()
            yield from scan(*args)

        replacement = self.sm._SignatureProject(
            "One", "old", "x64", self.project.entries[:1]
        )
        with patch.object(self.sm._ProjectScan, "scan", paused_scan):
            page.preview(self.project)
            try:
                self.wait_until(entered.is_set)
                self.assertFalse(page.cancel.isHidden())
                heartbeat = threading.Event()
                self.ui._qt[2].QTimer.singleShot(1, heartbeat.set)
                self.wait_until(heartbeat.is_set)
                self.assertFalse(stopped.is_set())
                # These signals are already queued when the user cancels.
                page.events_out.update.emit(page.token, "Late progress")
                page.events_out.update.emit(page.token, RuntimeError("old scan"))
                page.events_out.update.emit(page.token, None)
                page.cancel.click()
                self.assertIsNone(page.job)
                self.assertIsNone(page.cache.snapshot)
                self.assertIsNone(page.incoming)
                page.preview(replacement)
            finally:
                release.set()
            self.wait_until(stopped.is_set)
            self.finish()
        self.assertFalse(resumed)
        self.assertIs(page.incoming, replacement)
        self.assertEqual([r.matches for r in page.rows], [(256,)])
        self.assertNotIn("Late progress", page.note.text())

    def test_only_gil_releasing_native_scanner_runs_in_worker(self):
        sm = self.sm
        project = sm._SignatureProject.from_table("Overlap = AA AA\nEnd = AA BB")
        threads = []

        def scan(data, pattern):
            threads.append(threading.get_ident())
            return bytes(data).find(pattern)

        module = SimpleNamespace(Signature=bytes.fromhex, scan_bytes=scan)
        for releases_gil in (False, True):
            module.SCAN_BYTES_RELEASES_GIL = releases_gil
            with (
                self.subTest(releases_gil=releases_gil),
                sm._Speedups.use(sm._Speedups(module=module)),
                patch.object(sm, "_PROJECT_CHUNK_SIZE", 2),
                patch.object(sm, "_PROJECT_SNAPSHOT_SIZE", 2),
                patch.object(
                    sm.idaapi,
                    "get_bytes",
                    lambda ea, n: b"\xaa\xaa\xaa\xbb"[ea - 256 : ea - 256 + n],
                ),
            ):
                self.page.preview(project)
                self.finish()
                self.assertEqual(
                    [r.matches for r in self.page.rows], [(256, 257), (258,)]
                )
                self.assertEqual(bool(threads), releases_gil)
                self.assertNotIn(threading.get_ident(), threads)
                threads.clear()

    def test_database_edit_while_worker_runs_blocks_rename(self):
        page = self.page
        page.set_project(self.project)
        self.finish()
        page.review.click()
        self.finish()
        entered = threading.Event()
        release = threading.Event()
        scan = self.sm._ProjectScan.scan

        def paused_scan(*args):
            entered.set()
            release.wait(2)
            yield from scan(*args)

        with (
            patch.object(self.sm._ProjectScan, "scan", paused_scan),
            patch.object(self.sm.idaapi, "set_name") as rename,
        ):
            page.apply.click()
            try:
                self.wait_until(entered.is_set)
                self.revision.return_value = 2
            finally:
                release.set()
            self.finish()
            rename.assert_not_called()
        self.assertTrue(page.reviewing)
        self.assertIn("changed", page.note.text())

    def test_worker_failure_allows_retry(self):
        with patch.object(
            self.sm._ProjectScan, "scan", side_effect=RuntimeError("scan failed")
        ):
            self.page.preview(self.project)
            self.finish()
        self.assertIn("scan failed", self.page.note.text())
        self.assertIsNone(self.page.cache.snapshot)
        self.assertIsNone(self.page.incoming)
        self.page.preview(self.project)
        self.finish()
        self.assertEqual(self.page.incoming, self.project)

    def test_cancel_or_edit_during_apply_preserves_review(self):
        page = self.page
        page.set_project(self.project)
        self.finish()
        page.review.click()
        self.finish()
        page.override.click()
        page.tree.topLevelItem(1).setCheckState(0, qt.Qt.CheckState.Checked)
        rows = page.rows
        with patch.object(self.sm.idaapi, "set_name") as rename:
            page.apply.click()
            page.apply.click()
            self.assertFalse(page.apply.isEnabled())
            page.cancel.click()
            self.finish()
            self.assertTrue(page.reviewing)
            self.assertEqual(page.selected(), [0, 1])
            page.apply.click()
            self.revision.return_value = 2
            self.finish()
            self.assertIn("changed", page.note.text())
            with patch.object(
                self.sm.idaapi, "get_bytes", side_effect=RuntimeError("read failed")
            ):
                page.apply.click()
                self.finish()
            self.assertIn("read failed", page.note.text())
            self.assertIs(page.rows, rows)
            self.assertEqual(page.selected(), [0, 1])
            rename.assert_not_called()

    def test_tab_exit_cancels_preflight_and_refresh_keeps_outcome(self):
        page = self.page
        page.set_project(self.project)
        self.finish()
        page.review.click()
        self.finish()
        with patch.object(self.sm.idaapi, "set_name", return_value=True) as rename:
            page.apply.click()
            self.ui._tabs.setCurrentIndex(0)
            qt.QTest.qWait(30)
            rename.assert_not_called()
            self.ui._tabs.setCurrentIndex(2)
            refresh = page.refresh

            def cancel_refresh(message):
                refresh(message)
                page.cancel.click()

            with patch.object(page, "refresh", side_effect=cancel_refresh):
                page.apply.click()
                self.finish()
            rename.assert_called_once()
            self.assertIn("Renamed 1 of 1", page.note.text())
            self.assertIn("cancelled", page.note.text())

    def test_reuse_and_restore_large_table(self):
        page = self.page
        page.preview(self.project)
        self.finish()
        with patch.object(page, "make_item", wraps=page.make_item) as make_item:
            page.accept.click()
            page.save.click()
            make_item.assert_not_called()
            self.ui._plugin._project_session = (
                page.key,
                page.project,
                True,
                page.rows * 500,
            )
            page.key = None
            page.open()
            make_item.assert_not_called()
            self.finish()
            self.assertEqual(page.tree.topLevelItemCount(), 1000)

    def test_switch_and_close_discard_pending_apply(self):
        page = self.page
        with patch.object(self.sm.idaapi, "set_name") as rename:
            for close in (False, True):
                page.set_project(self.project)
                self.finish()
                page.review.click()
                self.finish()
                page.apply.click()
                if close:
                    self.dialog.close()
                else:
                    self.path.return_value = "other.i64"
                self.finish()
                self.assertFalse(page.timer.isActive())
                rename.assert_not_called()

    def test_open_saved_project_resolves_asynchronously(self):
        self.load.return_value = self.project
        self.path.return_value = "saved.i64"
        self.page.open()
        self.assertIsNotNone(self.page.job)
        self.finish()
        self.assertEqual(len(self.page.rows), 2)
        self.assertTrue(self.page.saved)
        self.save.assert_not_called()

    def test_preview_separate_from_save_and_reopen(self):
        page = self.page
        page.preview(self.project)
        self.finish()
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
        self.finish()
        page.accept.click()
        page.review.click()
        self.finish()
        self.assertEqual(page.selected(), [0])
        page.override.click()
        self.assertEqual(page.selected(), [0])
        page.tree.topLevelItem(1).setCheckState(0, qt.Qt.CheckState.Checked)
        self.assertEqual(page.selected(), [0, 1])
        page.override.click()
        with patch.object(
            self.project_ui, "_apply_project_renames", return_value="Done"
        ) as apply:
            page.apply.click()
            self.finish()
            self.assertEqual(apply.call_args.args[2:], ([0], False))
            self.assertEqual(apply.call_args.kwargs["verified_rows"], page.rows)
            self.assertIn("Done", page.note.text())

    def test_cancel_and_switch_ignore_worker_result(self):
        page = self.page
        done = threading.Event()

        def worker(path, cancelled, progress):
            progress("Reading")
            done.set()
            return self.project

        with patch.object(self.project_ui, "_import_idb_project", side_effect=worker):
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

    def test_add_preserves_original_name_and_edited_ida_mask(self):
        name = "  Game::Box<猫>::operator==  "
        sm = self.sm
        signature = sm.Signature(sm.SignatureByte(n, False) for n in range(4))
        self.ui.show_signature_result(
            sm.GeneratedSignature(signature), sm.SigMakerSettings()
        )
        editor = self.ui._editor
        editor.cells[1].click()
        with patch.object(
            self.ui._qt[0].QInputDialog, "getText", return_value=(name, True)
        ):
            editor.add.click()
            self.finish()
        (entry,) = self.page.project.entries
        self.assertEqual(entry.name, name)
        with patch.object(
            self.ui._qt[0].QInputDialog, "getMultiLineText", return_value=("", False)
        ) as edit:
            self.page.edit_table()
        self.assertIn('"', edit.call_args.args[2])
        self.assertIn(f'"{name}"', edit.call_args.args[3])
        self.assertEqual(entry.pattern, format(editor._signature, "ida"))
        self.assertIn("?", entry.pattern)
        self.save.assert_not_called()

    def test_successful_worker_previews_without_writes(self):
        page = self.page
        threads = []

        def worker(path, cancelled, progress):
            threads.append(threading.get_ident())
            return self.project

        with patch.object(self.project_ui, "_import_idb_project", side_effect=worker):
            page.read_idb("old.i64")
            self.finish()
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
        self.finish()
        self.page.accept.click()
        self.assertEqual(self.page.project, self.project)

    def test_reopen_restores_table_after_database_error(self):
        page = self.page
        page.set_project(self.project)
        self.finish()
        self.path.side_effect = RuntimeError("database unavailable")
        page.open()
        self.assertEqual(page.tree.topLevelItemCount(), 0)
        self.path.side_effect = None
        page.open()
        self.finish()
        self.assertEqual(page.tree.topLevelItemCount(), 2)
        self.assertEqual(page.tree.topLevelItem(0).text(0), "first")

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
        self.finish()
        page.accept.click()
        page.review.click()
        self.finish()
        widgets = self.ui._qt[0]
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "build.i64"
            target.write_bytes(b"original")
            script = target.with_suffix(".py")
            with (
                patch.object(self.project_ui, "_project_script", return_value="# example"),
                patch.object(widgets.QDialog, "exec", return_value=1),
                patch.object(
                    widgets.QFileDialog,
                    "getSaveFileName",
                    side_effect=[(str(target), ""), (str(script), "")],
                ),
            ):
                page.script.click()
                self.finish()
                self.assertEqual(target.read_bytes(), b"original")
                page.script.click()
                self.finish()
                self.assertEqual(script.read_text(), "# example")

    def test_unavailable_import_keeps_json_and_table_enabled(self):
        with patch.object(self.project_ui, "_project_python", return_value=None):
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
        self.finish()
        page.review.click()
        self.finish()
        widgets = self.ui._qt[0]
        with tempfile.TemporaryDirectory() as folder:
            script = Path(folder) / "rename.py"
            with (
                patch.object(self.project_ui, "_project_script", side_effect=["old", "new"]),
                patch.object(widgets.QDialog, "exec", return_value=1),
                patch.object(
                    widgets.QFileDialog,
                    "getSaveFileName",
                    return_value=(str(script), ""),
                ),
            ):
                page.script.click()
                self.finish()
            self.assertFalse(script.exists())
            self.assertIn("review again", page.note.text())

    def test_per_entry_target_pinning_survives_global_mode_switch(self):
        page = self.page
        sm = self.sm
        self.data[:] = bytes(4) + b"\xaa\xbb" + bytes(6) + b"\xcc\xdd" + bytes(4)
        base = 0x100
        segment = SimpleNamespace(start_ea=base, end_ea=base + len(self.data))
        with (
            patch.object(
                sm.idaapi, "get_fchunk", side_effect=lambda ea: SimpleNamespace(refqty=1)
            ),
            patch.object(
                sm.idaapi,
                "get_func",
                side_effect=lambda ea: SimpleNamespace(start_ea=0x100 if ea == 0x104 else 0x200),
            ),
            patch.object(sm.idaapi, "get_first_seg", return_value=segment),
            patch.object(sm.idaapi, "get_next_seg", return_value=None),
            patch.object(
                sm.idaapi,
                "get_bytes",
                side_effect=lambda ea, n: bytes(self.data[ea - base : ea - base + n]),
            ),
            patch.object(sm.idaapi, "get_func_name", return_value=""),
            patch.object(sm.idaapi, "get_name", return_value=""),
            patch.object(sm.idaapi, "get_full_flags", return_value=0),
            patch.object(sm.idaapi, "has_user_name", return_value=False),
            patch.object(sm.idaapi, "is_mapped", return_value=True),
            patch.object(sm.idaapi, "is_tail", return_value=False),
            patch.object(sm.idaapi, "is_uname", return_value=True),
            patch.object(sm.idaapi, "get_name_ea", return_value=sm.idaapi.BADADDR),
        ):
            page.set_project(self.project)
            self.finish()
            page.review.click()
            self.finish()
            self.assertFalse(page.target_mode.isHidden())
            self.assertFalse(page.rows[0].function)
            self.assertEqual(page.rows[0].rename_ea, 0x104)

            # Pin row 0 to Containing function while default stays Matched address.
            page.tree.setCurrentItem(page.tree.topLevelItem(0))
            idx = page.target_mode.findData(True)
            page.target_mode.setCurrentIndex(idx)
            self.finish()
            self.assertFalse(page.saved)
            self.assertIs(page.project.entries[0].function, True)
            self.assertIsNone(page.project.entries[1].function)
            self.assertEqual((page.rows[0].rename_ea, page.rows[0].function), (0x100, True))
            self.assertEqual((page.rows[1].rename_ea, page.rows[1].function), (0x10C, False))
            self.assertIn("Pinned for this entry.", page.explanation.text())
            self.assertEqual(page.selected(), [])

            # Switching global mode updates unpinned row 1 and preserves row 0 pin.
            page.function_button.click()
            self.finish()
            self.assertTrue(page.default_function)
            self.assertEqual((page.rows[0].rename_ea, page.rows[0].function), (0x100, True))
            self.assertEqual((page.rows[1].rename_ea, page.rows[1].function), (0x200, True))


class StandaloneProjectTests(ProjectTests):
    standalone = True
