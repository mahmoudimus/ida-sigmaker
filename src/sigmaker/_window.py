# pragma: exclude file
from __future__ import annotations

import contextlib
import dataclasses
import pathlib
import sys
import typing
import weakref

import idaapi

from . import (
    Clipboard,
    GeneratedSignature,
    PLUGIN_AUTHOR,
    PLUGIN_VERSION,
    SearchResults,
    SigMakerPlugin,
    SigMakerSettings,
    SignatureSearcher,
    SignatureType,
    UIServices,
    UserCanceledError,
    WildcardPolicy,
    _AUTO_SEARCH_MAX_DB_BYTES,
    _FORMAT_LABELS,
    _IDA_IS_IDAQ,
    _MAX_CACHE_MIB,
    _SEARCH_DEBOUNCE_MS,
    _SEARCH_MIN_DEFINED_BYTES,
    _SETTINGS_UNSET_MASK,
    _Speedups,
    _database_span_bytes,
    _func_name_suffix,
    _load_qt,
    _plain_tooltip,
    _wildcard_operand_specs,
    defined_byte_count,
)
from ._editor import _SignatureEditor
from ._project_ui import _ProjectPage, _theme_colors


# The standalone builder embeds the same PNG shipped in the package.
_ABOUT_LOGO = None


def _code_font(G):
    font = G.QFontDatabase.systemFont(G.QFontDatabase.SystemFont.FixedFont)
    system = font.family() if G.QFontInfo(font).fixedPitch() else "monospace"
    # Read the listing itself. The dock and its title use the UI font.
    with contextlib.suppress(AttributeError, RuntimeError, TypeError, ValueError):
        viewer = idaapi.get_last_widget(idaapi.IWID_DISASM) or idaapi.find_widget("IDA View-A")
        if viewer and idaapi.get_widget_type(viewer) == idaapi.BWN_DISASM:
            widget = idaapi.PluginForm.TWidgetToPyQtWidget(viewer)
            listing = widget.font()
            if isinstance(listing, G.QFont):
                font = G.QFont(listing)
                info = G.QFontInfo(font)
                # Qt can substitute an unrelated fixed font for a missing family.
                if info.fixedPitch() and info.family().casefold() == font.family().casefold():
                    return font

    font.setFamilies([
        "JetBrains Mono", "Cascadia Mono", "IBM Plex Mono", "Menlo", "Consolas", system
    ])
    font.setStyleHint(G.QFont.StyleHint.Monospace)
    return font


class SigMakerContent:
    """Shared Create, Search and Project pages for the floating dialogs."""

    def __init__(self, plugin: "SigMakerPlugin", search_only: bool = False) -> None:
        self._plugin = plugin
        self._search_only = search_only
        self._tabs = self._result_tree = self._recent_tree = None
        self._search_edit = self._search_tree = None
        self._copy_button = None
        self._editor = None
        self._scope_anchor = None
        self._query_revision = 0
        self._unchecked_range = False

    def build(self, container) -> None:
        self._qt = _load_qt()
        if self._qt is None:
            return
        W, G, C = self._qt
        self._user_role = int(C.Qt.ItemDataRole.UserRole)
        self._mono = _code_font(G)
        self._theme = _theme_colors(container, self._qt)
        self._auto_search_ok = _database_span_bytes() <= _AUTO_SEARCH_MAX_DB_BYTES
        outer = W.QVBoxLayout(container)
        outer.setContentsMargins(10, 10, 10, 10)
        search_layout = outer
        if not self._search_only:
            self._tabs = W.QTabWidget()
            corner = W.QWidget()
            tools = W.QHBoxLayout(corner)
            tools.setContentsMargins(8, 0, 10, 8)
            tools.setSpacing(8)
            tool_qss = (
                f"QToolButton {{ background: {self._theme.button};"
                f" color: {self._theme.button_text};"
                f" border: 1px solid {self._theme.mid}; border-radius: 4px;"
                " padding: 2px 8px; }"
                f"QToolButton:hover, QToolButton:focus {{ border-color: {self._theme.highlight}; }}"
                f"QToolButton:pressed {{ background: {self._theme.midlight}; }}"
            )
            simd_tip = (
                f"SigMaker v{PLUGIN_VERSION} · "
                f"{'SIMD enabled' if _Speedups.current().available else 'SIMD disabled'}"
            )
            about = W.QToolButton()
            about.setText("About…")
            about.setStyleSheet(tool_qss)
            about.setToolTip(simd_tip)
            about.clicked.connect(self._show_about)
            tools.addWidget(about)
            settings = W.QToolButton()
            settings.setText("Settings…")
            settings.setStyleSheet(tool_qss)
            settings.setToolTip(simd_tip)
            settings.clicked.connect(lambda: self._plugin._action_settings())
            tools.addWidget(settings)
            self._tabs.setCornerWidget(corner)

            # Windows caps the corner at the tab height. Install the bar last
            # so font changes reach the tools first. Allow for the pane overlap.
            class TabBar(W.QTabBar):
                def tabSizeHint(self, index):
                    size = super().tabSizeHint(index)
                    size.setHeight(max(size.height(), corner.sizeHint().height() + 2))
                    return size

            self._tabs.setTabBar(TabBar())
            # macOS centers a segmented control across the pane border.
            # Keep the tab frame and corner tools together above the pages.
            if sys.platform == "darwin":
                style = W.QStyleFactory.create("Fusion")
                if style is not None:
                    style.setParent(self._tabs)
                    for widget in (self._tabs, self._tabs.tabBar(), about, settings):
                        widget.setStyle(style)
            outer.addWidget(self._tabs)
            # QTabWidget includes hidden pages in its preferred size even with
            # an Ignored size policy. Windows can reapply that size after show.
            class SecondaryPage(W.QWidget):
                def sizeHint(self):
                    if self.sizePolicy().verticalPolicy() == W.QSizePolicy.Policy.Ignored:
                        return C.QSize(0, 0)
                    return super().sizeHint()

                def heightForWidth(self, width):
                    if self.sizePolicy().verticalPolicy() == W.QSizePolicy.Policy.Ignored:
                        return 0
                    return super().heightForWidth(width)

            create = W.QWidget()
            search = SecondaryPage()
            # The hidden match list should not force a tall empty Create page.
            search.setSizePolicy(W.QSizePolicy.Policy.Preferred, W.QSizePolicy.Policy.Ignored)
            self._tabs.addTab(create, "Create")
            self._tabs.addTab(search, "Search")
            project = SecondaryPage()
            project.setSizePolicy(W.QSizePolicy.Policy.Ignored, W.QSizePolicy.Policy.Ignored)
            self._tabs.addTab(project, "Project")
            self._project_page = _ProjectPage(self, project)
            if isinstance(container, W.QDialog):
                container.finished.connect(self._project_page.close)
            create_layout = W.QVBoxLayout(create)
            search_layout = W.QVBoxLayout(search)
            if sys.platform == "darwin":
                for layout in (create_layout, search_layout):
                    layout.setContentsMargins(9, 9, 9, 9)
            self._build_create(create_layout)
            self._tabs.currentChanged.connect(self._page_changed)
        self._build_search(search_layout, container)

    def _show_about(self):
        W, G, C = self._qt
        dialog = W.QDialog(self._tabs)
        dialog.setObjectName("sigmakerAbout")
        dialog.setAttribute(C.Qt.WidgetAttribute.WA_DeleteOnClose)
        dialog.setWindowTitle("About SigMaker")
        layout = W.QVBoxLayout(dialog)
        layout.setContentsMargins(18, 18, 18, 14)
        layout.setSpacing(14)
        logo_width = 108
        column_gap = 18

        def link(text, url):
            label = W.QLabel(f'<a href="{url}">{text}</a>')
            label.setTextInteractionFlags(C.Qt.TextInteractionFlag.TextBrowserInteraction)
            label.setOpenExternalLinks(True)
            return label

        header = W.QHBoxLayout()
        header.setSpacing(column_gap)
        pixmap = G.QPixmap()
        if _ABOUT_LOGO:
            pixmap.loadFromData(C.QByteArray.fromBase64(_ABOUT_LOGO))
        else:
            pixmap.load(str(pathlib.Path(__file__).with_name("about.png")))
        if not pixmap.isNull():
            logo = W.QLabel()
            logo.setObjectName("aboutLogo")
            scale = dialog.devicePixelRatioF()
            pixmap = pixmap.scaledToWidth(
                round(logo_width * scale), C.Qt.TransformationMode.SmoothTransformation
            )
            pixmap.setDevicePixelRatio(scale)
            logo.setPixmap(pixmap)
            header.addWidget(logo)

        details = W.QGridLayout()
        details.setHorizontalSpacing(16)
        details.setVerticalSpacing(5)
        heading = W.QLabel(f"<big><b>SigMaker</b></big> &nbsp; v{PLUGIN_VERSION}")
        heading.setTextInteractionFlags(C.Qt.TextInteractionFlag.TextSelectableByMouse)
        details.addWidget(heading, 0, 0, 1, 2)
        github = f"https://github.com/{PLUGIN_AUTHOR}"
        links = (
            ("Author", "Mahmoud Abdelkader", github),
            ("Website", "mahmoudimus.com", "https://mahmoudimus.com"),
            ("Source", f"{PLUGIN_AUTHOR}/ida-sigmaker", github + "/ida-sigmaker"),
        )
        for row, (name, text, url) in enumerate(links, 1):
            details.addWidget(W.QLabel(name), row, 0)
            details.addWidget(link(text, url), row, 1)
        simd_summary, simd_detail = _simd_status_text()
        simd_value = simd_summary.split("SIMD speedups ", 1)[-1].capitalize()
        simd_label = W.QLabel(simd_value)
        simd_label.setTextFormat(C.Qt.TextFormat.PlainText)
        simd_label.setTextInteractionFlags(
            C.Qt.TextInteractionFlag.TextSelectableByMouse
        )
        if simd_detail:
            simd_label.setToolTip(_plain_tooltip(simd_detail))
        details.addWidget(W.QLabel("SIMD"), len(links) + 1, 0)
        details.addWidget(simd_label, len(links) + 1, 1)
        details.setColumnStretch(1, 1)
        header.addLayout(details, 1)
        layout.addLayout(header)

        line = W.QFrame()
        line.setFrameShape(W.QFrame.Shape.HLine)
        line.setForegroundRole(G.QPalette.ColorRole.Mid)
        layout.addWidget(line)
        credits = W.QGridLayout()
        credits.setHorizontalSpacing(column_gap)
        credits.setVerticalSpacing(7)
        credits.setColumnMinimumWidth(0, logo_width)
        credits.setColumnStretch(1, 1)
        credits.addWidget(W.QLabel("<b>Shoutouts</b>"), 0, 0, 1, 2)
        credits.addWidget(link("@AceSLS", "https://github.com/AceSLS"), 1, 0)
        credits.addWidget(W.QLabel("Thanks for all the testing!"), 1, 1)
        credits.addWidget(link("@OshidaBCF", "https://github.com/OshidaBCF"), 2, 0)
        credits.addWidget(W.QLabel("Thanks for testing on large IDBs and themes!"), 2, 1)
        layout.addLayout(credits)

        buttons = W.QDialogButtonBox(W.QDialogButtonBox.StandardButton.Ok)
        buttons.accepted.connect(dialog.accept)
        layout.addWidget(buttons)
        dialog.open()

    def _label(self, text):
        W, _, C = self._qt
        label = W.QLabel(text)
        label.setTextFormat(C.Qt.TextFormat.PlainText)
        label.setWordWrap(True)
        label.setSizePolicy(W.QSizePolicy.Policy.Ignored, W.QSizePolicy.Policy.Preferred)
        return label

    @staticmethod
    def _style_tree(tree, theme=None):
        tree.setRootIsDecorated(False)
        tree.setAlternatingRowColors(True)
        tree.setUniformRowHeights(True)
        if theme is not None and (theme.mismatched or theme.alt_mismatch):
            tree.setStyleSheet(
                f"QTreeWidget {{ alternate-background-color: {theme.alt_base}; }}"
                "QTreeWidget::item { padding: 1px 4px; }"
            )
        else:
            tree.setStyleSheet("QTreeWidget::item { padding: 1px 4px; }")

    def _tree(self, left, right):
        W, _, C = self._qt

        class ResultTree(W.QTreeWidget):
            def keyPressEvent(self, event):
                # macOS does not consistently emit itemActivated on Return.
                if event.key() in (C.Qt.Key.Key_Return, C.Qt.Key.Key_Enter):
                    if self.selectedItems():
                        self.itemActivated.emit(self.selectedItems()[0], 0)
                    event.accept()
                    return
                super().keyPressEvent(event)

        tree = ResultTree()
        self._style_tree(tree, getattr(self, "_theme", None))
        tree.setHeaderLabels([left, right])
        tree.header().setSectionResizeMode(0, W.QHeaderView.ResizeMode.ResizeToContents)
        tree.itemActivated.connect(self._on_row_activated)
        return tree

    def _button(self, text, handler):
        button = self._qt[0].QPushButton(text)
        button.setAutoDefault(False)
        button.clicked.connect(lambda _=False: handler())
        return button

    def _build_create(self, layout):
        layout.setSpacing(6)
        W, G, C = self._qt
        actions = W.QHBoxLayout()
        self._source = self._label("")
        self._source.setFont(self._mono)
        self._source.setTextFormat(C.Qt.TextFormat.RichText)
        self._source.setWordWrap(False)
        actions.addWidget(self._source, 1)
        self._recent_menu = W.QPushButton("Recent")
        self._recent_menu.setAutoDefault(False)
        self._recent_menu.setMenu(W.QMenu(self._recent_menu))
        self._recent_menu.hide()
        actions.addWidget(self._recent_menu)
        self._generate = W.QToolButton()
        self._generate.setPopupMode(W.QToolButton.ToolButtonPopupMode.MenuButtonPopup)
        # Keep the menu inside the same frame even on macOS, where the
        # native split button draws a separate, baseline-aligned arrow.
        theme = self._theme
        self._generate.setStyleSheet(f"""
            QToolButton {{
                background: {theme.button}; color: {theme.button_text};
                border: 1px solid {theme.mid}; border-radius: 4px;
                padding: 2px 29px 2px 6px;
            }}
            QToolButton:hover, QToolButton:focus {{ border-color: {theme.highlight}; }}
            QToolButton:pressed {{ background: {theme.midlight}; }}
            QToolButton::menu-arrow {{ width: 10px; height: 8px; }}
            QToolButton::menu-button {{
                subcontrol-origin: padding; subcontrol-position: right center;
                width: 23px; border-left: 1px solid {theme.mid};
            }}
        """)
        menu = W.QMenu(self._generate)
        self._generate.setMenu(menu)
        self._selection_range = None
        self._selection_mode = 0
        self._selection_modes = []
        for label, handler in (
            ("Entire selection", self._plugin._action_copy_selection),
            ("Shortest unique in selection", self._plugin._action_shortest_selection),
            ("Unique from selection start", self._plugin._action_selection_start),
        ):
            action = menu.addAction(label)
            action.setCheckable(True)
            index = len(self._selection_modes)
            action.triggered.connect(lambda _=False, i=index: self._choose_selection(i))
            self._selection_modes.append((action, handler))
        menu.aboutToShow.connect(self._update_context)
        menu.addSeparator()
        for label, handler in (
            ("At cursor", self._plugin._action_create_cursor),
            ("Shortest unique in function", self._plugin._action_create_function),
            ("From function entry", self._plugin._action_function_entry),
            ("Entire function", self._plugin._action_entire_function),
            ("From cross-references", self._plugin._action_create_xrefs),
        ):
            menu.addAction(label).triggered.connect(lambda _=False, fn=handler: fn())
        self._generate.clicked.connect(self._generate_primary)
        actions.addWidget(self._generate)
        layout.addLayout(actions)
        context = W.QHBoxLayout()
        self._generation_context = self._label("")
        self._chunk_picker = W.QComboBox()
        self._chunk_picker.setFont(self._mono)
        self._chunk_picker.setAccessibleName("Function chunk")
        self._chunk_picker.currentIndexChanged.connect(self._select_chunk)
        context.addWidget(self._generation_context, 1)
        context.addWidget(self._chunk_picker)
        layout.addLayout(context)
        self._reset_chunks()
        self._create_layout = layout
        self._rows = W.QWidget()
        rows = W.QVBoxLayout(self._rows)
        rows.setContentsMargins(0, 0, 0, 0)
        self._status_label = self._label(
            "Ctrl-Alt-S   Open SigMaker.\n"
            "Ctrl-Alt-F   Search for a signature.\n\n"
            "Use the button menu for functions, references or a selection."
        )
        rows.addWidget(self._status_label)
        self._result_tree = self._tree("Format", "Signature")
        self._result_tree.hide()
        self._recent_tree = self._tree("Address", "Recent signatures")
        rows.addWidget(self._result_tree, 5)
        rows.addWidget(self._recent_tree, 4)
        footer = W.QHBoxLayout()
        self._feedback = self._label("Select a row to copy its full signature.")
        footer.addWidget(self._feedback, 1)
        self._copy_button = self._button("Copy selected", self._copy_selected)
        self._copy_button.setEnabled(False)
        footer.addWidget(self._copy_button)
        rows.addLayout(footer)
        layout.addWidget(self._rows, 1)
        self._update_context()

        class ActivationFilter(C.QObject):
            def eventFilter(inner, obj, event):
                if event.type() in (C.QEvent.Type.WindowActivate, C.QEvent.Type.FocusIn):
                    self._update_context()
                    if self._tabs.currentIndex() == 2:
                        self._project_page.open()
                return False

        self._activation = ActivationFilter(self._tabs)
        self._tabs.window().installEventFilter(self._activation)
        self._generate.installEventFilter(self._activation)
        for tree in (self._result_tree, self._recent_tree):
            tree.itemSelectionChanged.connect(
                lambda tree=tree: self._selection_changed(tree)
            )
            shortcut = getattr(G, "QShortcut", None) or W.QShortcut
            copy = shortcut(G.QKeySequence.StandardKey.Copy, tree)
            copy.setContext(self._qt[2].Qt.ShortcutContext.WidgetShortcut)
            copy.activated.connect(self._copy_selected)
        self._refresh_recent()
        if not self._recent_tree.topLevelItemCount():
            self._feedback.hide()
            self._copy_button.hide()

    def _describe_range(self, start, end):
        title = f"{end - start:,} bytes"
        span = f"{start:#x} – {end - 1:#x}"
        self._source.setText(f"<b>{title}</b> &nbsp; {span}")
        self._source.setToolTip(f"{title} · {span}")

    def _choose_selection(self, index):
        previous = self._selection_range
        self._selection_mode = index
        handler = self._update_context()
        if previous is not None and previous == self._selection_range:
            handler()

    def _update_context(self):
        selection = None
        with contextlib.suppress(Exception):
            selected, start, end = idaapi.read_range_selection(idaapi.get_current_viewer())
            if selected and end > start:
                selection = (start, end)
        if selection != self._selection_range:
            self._selection_range = selection
            self._selection_mode = 0
        for i, (action, _) in enumerate(self._selection_modes):
            action.setEnabled(selection is not None)
            action.setChecked(selection is not None and i == self._selection_mode)
        if selection is not None:
            if self._rows.isVisibleTo(self._tabs):
                self._describe_range(*selection)
            action, handler = self._selection_modes[self._selection_mode]
            self._generate.setText(action.text())
            return handler
        data = False
        with contextlib.suppress(Exception):
            ea = idaapi.get_screen_ea()
            if self._rows.isVisibleTo(self._tabs):
                self._describe_address(int(ea))
            if idaapi.is_mapped(ea):
                flags = idaapi.get_flags(ea)
                data = idaapi.is_data(flags) and not idaapi.is_code(flags)
        if data:
            self._generate.setText("From xrefs")
            return self._plugin._action_create_xrefs
        self._generate.setText("Generate at cursor")
        return self._plugin._action_create_cursor

    def _describe_address(self, ea, mode=""):
        from html import escape

        # A shared tail may belong to several functions. Keep the original name.
        owner = int(self._chunks[0].address) if self._chunks else ea
        name = _func_name_suffix(owner).strip()[1:-1]
        self._source.setToolTip(_plain_tooltip(name))
        short = self._source.fontMetrics().elidedText(
            name, self._qt[2].Qt.TextElideMode.ElideRight, 135
        )
        title = f"<b>{escape(short)}</b> &nbsp; " if name else ""
        suffix = f" &nbsp; · &nbsp; {escape(mode)}" if mode else ""
        self._source.setText(f"{title}{ea:#x}{suffix}")

    def _generate_primary(self):
        handler = self._update_context()
        handler()

    def _remember_operands(self, checked):
        store = self._plugin._settings_store
        store.save(dataclasses.replace(store.load(), show_operands=bool(checked)))

    def _find_edited(self, text, scope_ea):
        self.focus_search()
        self._search_edit.setText(text)
        self._segment_only.setChecked(scope_ea is not None)
        self._scope_anchor = scope_ea
        self._segment_only.setText(
            f"Segment containing {scope_ea:#x}" if scope_ea is not None else "Current segment only"
        )
        editor = self._editor
        signature = editor._signature if editor else None
        results = self.run_search(force=True)
        if (
            results is None
            or editor is None
            or editor.widget.isHidden()
            or signature is not editor._signature
            or editor._scope != scope_ea
            or format(signature, "ida") != text
        ):
            return
        count = results.match_count
        if count == 1:
            status = "Unique" if int(results.matches[0]) == editor._address else "1 match elsewhere"
        else:
            status = f"{count} matches"
        editor._status(status + editor._suffix())

    def _build_search(self, layout, container):
        layout.setSpacing(4)
        W, _, C = self._qt
        self._search_edit = W.QLineEdit()
        # The default 32,767 characters can silently turn a range into a prefix.
        self._search_edit.setMaxLength(2**31 - 1)
        self._search_edit.setPlaceholderText("Paste a signature in any supported format")
        self._search_edit.setFont(self._mono)
        self._search_edit.setClearButtonEnabled(True)
        row = W.QHBoxLayout()
        row.addWidget(self._search_edit, 1)
        row.addWidget(self._button("Search", lambda: self.run_search(force=True)))
        layout.addLayout(row)
        self._segment_only = W.QCheckBox("Current segment only")
        self._segment_only.setChecked(self._plugin._settings_store.load().scope_to_segment)
        layout.addWidget(self._segment_only)
        self._count_label = self._label("Enter a signature to find matches.")
        layout.addWidget(self._count_label)
        self._search_tree = self._tree("Address", "Function")
        layout.addWidget(self._search_tree, 1)
        layout.addWidget(self._label("Double-click a match or press Enter to jump."))
        self._search_timer = C.QTimer(container)
        self._search_timer.setSingleShot(True)
        self._search_timer.setInterval(_SEARCH_DEBOUNCE_MS)
        self._search_timer.timeout.connect(self.run_search)
        self._search_edit.textChanged.connect(self._schedule_search)
        self._segment_only.toggled.connect(self._schedule_search)
        self._search_edit.returnPressed.connect(lambda: self.run_search(force=True))

    def _page_changed(self, index):
        if index == 2:
            # Hide unused import/review controls before measuring Project.
            self._project_page.open()
        policy = self._qt[0].QSizePolicy.Policy
        self._tabs.widget(1).setSizePolicy(
            policy.Preferred, policy.Preferred if index == 1 else policy.Ignored
        )
        self._tabs.widget(2).setSizePolicy(
            policy.Preferred if index == 2 else policy.Ignored,
            policy.Preferred if index == 2 else policy.Ignored,
        )
        if index != 2 and self._project_page.busy():
            self._project_page.dismiss()
        if index == 0 and self._editor is not None:
            self._editor.fit()
        if index == 2:
            window = self._tabs.window()
            height = max(window.height(), 450)
            if self._project_page.choices.isVisibleTo(self._tabs):
                height = window.minimumSizeHint().height() + 8
            window.resize(max(window.width(), 680), height)
        if index == 1:
            window = self._tabs.window()
            if window.height() < 350:
                window.resize(window.width(), 350)
            self._search_edit.setFocus()
        else:
            self._search_timer.stop()

    def focus_search(self) -> None:
        if self._tabs is not None:
            self._tabs.setCurrentIndex(1)
        if self._search_edit is not None:
            self._search_edit.setFocus()
            self._search_edit.selectAll()

    def _schedule_search(self, *_args):
        self._query_revision += 1
        self._scope_anchor = None
        self._segment_only.setText("Current segment only")
        self._search_timer.stop()
        self._search_tree.clear()
        text = self._search_edit.text().strip()
        self._count_label.setText("Press Enter to search." if text else "Enter a signature to find matches.")
        if text:
            self._search_timer.start()

    def run_search(self, force: bool = False) -> SearchResults | None:
        self._query_revision += 1
        revision = self._query_revision
        self._search_timer.stop()
        self._search_tree.clear()
        text = self._search_edit.text().strip()
        if not text:
            self._count_label.setText("Enter a signature to find matches.")
            return
        if not force:
            if not self._auto_search_ok:
                self._count_label.setText("Press Enter to search this large database.")
                return
            if defined_byte_count(text) < _SEARCH_MIN_DEFINED_BYTES:
                self._count_label.setText("Press Enter to search.")
                return
        try:
            scope_ea = self._scope_anchor
            if scope_ea is None and self._segment_only.isChecked():
                scope_ea = idaapi.get_screen_ea()
            if scope_ea is not None and SignatureSearcher._scope_for_ea(scope_ea) is None:
                self._count_label.setText("Segment unavailable")
                return
            # The library may return hits collected before cancellation. The
            # dialog needs a complete count before reporting uniqueness.
            services = UIServices.current()

            def check_cancel():
                if services.cancel_requested():
                    raise UserCanceledError("Search canceled")
                return False

            with UIServices.use(dataclasses.replace(services, cancel_requested=check_cancel)):
                results = SignatureSearcher.from_signature(text).search(scope_ea=scope_ea)
        except UserCanceledError:
            self._count_label.setText("Search canceled")
            return
        except Exception as exc:
            self._count_label.setText(f"Search error: {exc}")
            return
        if revision != self._query_revision:
            return
        if results.error:
            self._count_label.setText(results.error)
            return
        count = results.match_count
        message = "1 match" if count == 1 else f"{count} matches"
        if count > 200:
            message += " · showing the first 200"
        self._count_label.setText(message)
        for match in results.matches[:200]:
            ea = int(match)
            name = _func_name_suffix(ea).strip()
            self._add_row(self._search_tree, ea, f"{ea:#x}", name[1:-1] or "—", None)
        return results

    def _selection_changed(self, tree):
        if tree.selectedItems():
            other = self._recent_tree if tree is self._result_tree else self._result_tree
            other.clearSelection()
        item = self._selected_item()
        payload = item.data(0, self._user_role) if item else {}
        label = "Copy selected"
        if "copy" in payload:
            source = item.text(0)
            label = f"Copy signature at {source}" if source.startswith("0x") else f"Copy {source}"
        self._copy_button.setText(label)
        self._copy_button.setEnabled("copy" in payload)
        self._feedback.setText("Enter jumps to the address." if "jump" in payload else "")

    def _selected_item(self):
        for tree in (self._result_tree, self._recent_tree):
            selected = tree.selectedItems()
            if selected:
                return selected[0]
        return None

    def _on_row_activated(self, item, _column) -> None:
        payload = item.data(0, self._user_role)
        if "jump" in payload:
            idaapi.jumpto(payload["jump"])
        elif "copy" in payload:
            self._copy(payload["copy"])

    def _copy_selected(self) -> None:
        item = self._selected_item()
        if item is not None:
            text = item.data(0, self._user_role).get("copy")
            if text is not None:
                self._copy(text)

    def _copy(self, text):
        ok = Clipboard.set_text(text)
        self._feedback.setText("Copied to clipboard" if ok else "Could not copy to clipboard.")

    def _add_row(self, tree, ea, left, right, copy_text):
        item = self._qt[0].QTreeWidgetItem([str(left), str(right)])
        payload = {}
        if ea is not None:
            payload["jump"] = int(ea)
        if ea is not None or tree is self._recent_tree:
            item.setFont(0, self._mono)
        if copy_text is not None:
            payload["copy"] = copy_text
        if copy_text is not None or tree is self._search_tree:
            item.setFont(1, self._mono)
        item.setToolTip(1, _plain_tooltip(copy_text or str(right)))
        item.setData(0, self._user_role, payload)
        tree.addTopLevelItem(item)

    def show_rows(self, status_text: str, rows) -> None:
        """Fill the Create page with format or xref rows."""
        if self._result_tree is None:
            return
        if self._editor is not None:
            self._editor.stop()
            self._editor.widget.hide()
        self._reset_chunks()
        self._recent_menu.hide()
        self._rows.show()
        self._result_tree.show()
        self._feedback.show()
        self._copy_button.show()
        self._update_context()
        self._status_label.setText(status_text)
        tree = self._result_tree
        tree.clear()
        rows = list(rows)
        xrefs = any(ea is not None for ea, *_ in rows)
        tree.setHeaderLabels(["Address", "Reference"] if xrefs else ["Format", "Signature"])
        for row in rows:
            self._add_row(tree, *row)
        if tree.topLevelItemCount():
            tree.setCurrentItem(tree.topLevelItem(0))

    def _reset_chunks(self, context=""):
        self._chunks = ()
        self._chunk_index = None
        self._chunk_edits = {}
        self._chunk_picker.clear()
        self._chunk_picker.hide()
        self._generation_context.setText(context)
        self._generation_context.setVisible(bool(context))

    def show_function_chunks(self, results, settings):
        if not results or self._search_only:
            return
        split = len(results) > 1
        self._reset_chunks(
            "Split function · Copy, Find and Project use only the selected chunk."
            if split else "Entire function"
        )
        self._chunk_settings = settings
        if split:
            for i, result in enumerate(results, 1):
                kind = "Entry" if i == 1 else "Chunk"
                self._chunk_picker.addItem(
                    f"{kind} {i}/{len(results)} · {int(result.address):#x} · "
                    f"{len(result.signature)} bytes"
                )
            self._chunk_picker.show()
        self._chunks = results
        self._select_chunk(0)

    def _select_chunk(self, index):
        if not self._chunks or index < 0:
            return
        if self._chunk_index is not None:
            self._chunk_edits[self._chunk_index] = self._editor.edits()
            self._chunk_settings = dataclasses.replace(
                self._chunk_settings, show_operands=self._editor.detail.isChecked()
            )
        self._chunk_index = index
        self._unchecked_range = True
        self._show_editor(self._chunks[index], self._chunk_settings)

    def show_signature_result(
        self, result: "GeneratedSignature", settings: "SigMakerSettings",
        *, unchecked_range: bool = False, context: str = "",
    ) -> None:
        if not result.signature or self._search_only:
            return
        self._reset_chunks(context)
        self._unchecked_range = unchecked_range
        self._show_editor(result, settings)

    def _show_editor(self, result, settings):
        if self._editor is None:
            self._editor = _SignatureEditor(self)
            self._create_layout.insertWidget(2, self._editor.widget, 1)
        self._rows.hide()
        self._editor.load(
            result, settings, edits=self._chunk_edits.get(self._chunk_index),
            verify_range=bool(self._chunks),
        )
        if self._unchecked_range and not self._chunks and result.address is not None:
            start = int(result.address)
            self._describe_range(start, start + len(result.signature))
        elif result.address is not None:
            groups = self._editor.groups
            self._describe_address(int(result.address), groups[0].mode if groups else "")
        else:
            self._source.setText("Selection")
        self._editor.widget.show()
        self._refresh_recent()
        self._recent_menu.setVisible(bool(self._recent_menu.menu().actions()))
        self._editor.fit()

    def _refresh_recent(self) -> None:
        if self._recent_tree is None:
            return
        self._recent_tree.clear()
        self._recent_menu.setText("Recent")
        menu = self._recent_menu.menu()
        menu.clear()
        for ea, text in self._plugin._recent.entries():
            action = menu.addAction(f"{ea:#x}{_func_name_suffix(ea)}   {text[:40]}")
            action.triggered.connect(lambda _=False, value=text: self._copy_recent(value))
            self._add_row(self._recent_tree, None, f"{ea:#x}", text, text)

        self._recent_tree.setVisible(bool(self._recent_tree.topLevelItemCount()))

    def _copy_recent(self, text):
        ok = Clipboard.set_text(text)
        self._recent_menu.setText("Recent · Copied" if ok else "Recent · Copy failed")

    def _stop_editor(self):
        if self._editor is not None:
            self._editor.stop()


class _FloatingDialog:
    """Each dialog type owns one window until IDA or the user closes it."""

    _instance = None
    _title: str
    _search_only: bool

    def __init__(self, plugin: "SigMakerPlugin") -> None:
        self._plugin = plugin
        self._dialog = None
        self._content = SigMakerContent(plugin, search_only=self._search_only)

    @classmethod
    def available(cls) -> bool:
        if _load_qt() is None:
            return False
        try:
            return callable(_IDA_IS_IDAQ) and _IDA_IS_IDAQ() is True
        except Exception:
            return False

    @classmethod
    def shown(cls) -> typing.Optional["_FloatingDialog"]:
        return cls._instance

    @classmethod
    def show(cls, plugin: "SigMakerPlugin") -> typing.Optional["_FloatingDialog"]:
        if not cls.available():
            return None
        if cls._instance is not None and cls._instance._dialog is not None:
            cls._instance._dialog.raise_()
            cls._instance._dialog.activateWindow()
            return cls._instance
        QtWidgets, _, QtCore = _load_qt()
        instance = cls(plugin)
        dialog = QtWidgets.QDialog()
        dialog.setWindowTitle(cls._title)
        attr = getattr(QtCore.Qt, "WA_DeleteOnClose", None)
        if attr is None:
            attr = QtCore.Qt.WidgetAttribute.WA_DeleteOnClose
        dialog.setAttribute(attr)
        instance._content.build(dialog)
        dialog.finished.connect(instance._content._search_timer.stop)
        dialog.finished.connect(instance._content._stop_editor)
        owner = weakref.ref(instance)
        dialog.finished.connect(lambda *_: cls._clear(owner()))
        dialog.destroyed.connect(lambda *_: cls._clear(owner()))
        if cls._search_only:
            dialog.resize(560, 360)
        else:
            dialog.resize(640, 320 if plugin._recent.entries() else 190)
        dialog.show()
        dialog.raise_()
        dialog.activateWindow()
        instance._dialog = dialog
        cls._instance = instance
        return instance

    @classmethod
    def _clear(cls, instance) -> None:
        if cls._instance is instance:
            cls._instance = None

    def focus_search(self) -> None:
        self._content.focus_search()


class SigMakerDialog(_FloatingDialog):
    """Main window. Generation only publishes results while this is open."""

    _title = "SigMaker"
    _search_only = False

    def show_rows(self, status_text: str, rows) -> None:
        self._content.show_rows(status_text, rows)

    def show_signature_result(
        self, result: "GeneratedSignature", settings: "SigMakerSettings",
        *, unchecked_range: bool = False, context: str = "",
    ) -> None:
        self._content.show_signature_result(
            result, settings, unchecked_range=unchecked_range, context=context
        )

    def show_function_chunks(self, results, settings):
        self._content.show_function_chunks(results, settings)


class SigMakerSearchDialog(_FloatingDialog):
    """Focused search surface with a match list."""

    _title = "SigMaker search"
    _search_only = True


def _simd_status_text() -> tuple[str, str]:
    """Return ``(summary, detail_tooltip)`` for the active SIMD speedups state."""
    speedups = _Speedups.current()
    if speedups.available:
        return f"SigMaker v{PLUGIN_VERSION} · SIMD speedups enabled", ""
    if speedups.diagnostic:
        return (
            f"SigMaker v{PLUGIN_VERSION} · SIMD speedups disabled (Python fallback)",
            speedups.diagnostic,
        )
    return f"SigMaker v{PLUGIN_VERSION} · SIMD speedups unavailable (Python fallback)", ""


def _apply_dialog_theme(dialog, qt) -> None:
    theme = _theme_colors(dialog, qt)
    if theme.mismatched:
        dialog.setStyleSheet(
            f"QGroupBox {{ border: 1px solid {theme.mid}; border-radius: 4px;"
            " margin-top: 8px; padding-top: 6px; }"
            f"QGroupBox::title {{ subcontrol-origin: margin; left: 8px;"
            f" color: {theme.text}; }}"
            f"QSpinBox {{ background: {theme.base}; color: {theme.text};"
            f" border: 1px solid {theme.mid}; border-radius: 3px; padding: 1px 4px; }}"
        )


def _exec_modal(dialog, qt) -> bool:
    exec_fn = dialog.exec if hasattr(dialog, "exec") else dialog.exec_
    return exec_fn() == int(qt[0].QDialog.DialogCode.Accepted)


class WildcardOperandsDialog:
    """Compact two-column Qt dialog for operand wildcard types."""

    def __init__(self, initial: WildcardPolicy, parent=None) -> None:
        self._initial = initial
        self._qt = _load_qt()
        if self._qt is None:
            raise RuntimeError("Qt is unavailable")
        W, _, C = self._qt
        self.dialog = dialog = W.QDialog(parent)
        dialog.setObjectName("sigmakerOperands")
        dialog.setWindowTitle("Wildcardable Operands")
        _apply_dialog_theme(dialog, self._qt)

        outer = W.QVBoxLayout(dialog)
        outer.setContentsMargins(12, 10, 12, 10)
        outer.setSpacing(8)
        intro = W.QLabel("Select operand types to wildcard:")
        intro.setTextFormat(C.Qt.TextFormat.PlainText)
        outer.addWidget(intro)

        common, arch, has_aarch64 = _wildcard_operand_specs()
        self.checks = {}

        def make_check(op_type: int, label: str, tip: str):
            box = W.QCheckBox(label)
            box.setChecked(op_type in initial.allowed_types)
            if tip:
                box.setToolTip(tip)
            self.checks[op_type] = box
            return box

        box = W.QGroupBox("Operand types")
        grid = W.QGridLayout(box)
        grid.setContentsMargins(8, 6, 8, 6)
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(2)
        if arch:
            for row, spec in enumerate(common):
                grid.addWidget(make_check(*spec), row, 0)
            for row, spec in enumerate(arch):
                grid.addWidget(make_check(*spec), row, 1)
        else:
            for index, spec in enumerate(common):
                grid.addWidget(make_check(*spec), index // 2, index % 2)
        outer.addWidget(box)

        self.a64_offsets = self.a64_registers = None
        if has_aarch64:
            a64 = W.QGroupBox("AArch64 field wildcards")
            row = W.QHBoxLayout(a64)
            row.setContentsMargins(8, 4, 8, 4)
            row.setSpacing(14)
            self.a64_offsets = W.QCheckBox("Struct offsets")
            self.a64_offsets.setChecked(initial.aarch64_struct_offsets)
            self.a64_offsets.setToolTip(
                "Wildcard only the bytes holding MOV/MOVK immediates and non-SP "
                "LDR/STR/LDP/STP offsets. Small MOV literals are masked too."
            )
            self.a64_registers = W.QCheckBox("Register fields")
            self.a64_registers.setChecked(initial.aarch64_register_fields)
            self.a64_registers.setToolTip(
                "Wildcard only the bytes holding register fields. "
                "Use instead of General register for tighter patterns."
            )
            row.addWidget(self.a64_offsets)
            row.addWidget(self.a64_registers)
            row.addStretch(1)
            outer.addWidget(a64)

        buttons = W.QDialogButtonBox(
            W.QDialogButtonBox.StandardButton.Ok
            | W.QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        outer.addWidget(buttons)

    def policy(self) -> WildcardPolicy:
        allowed = (self._initial.allowed_types - set(self.checks)) | {
            op_type for op_type, box in self.checks.items() if box.isChecked()
        }
        return dataclasses.replace(
            self._initial,
            allowed_types=frozenset(allowed),
            aarch64_struct_offsets=(
                self.a64_offsets.isChecked()
                if self.a64_offsets is not None
                else self._initial.aarch64_struct_offsets
            ),
            aarch64_register_fields=(
                self.a64_registers.isChecked()
                if self.a64_registers is not None
                else self._initial.aarch64_register_fields
            ),
        )

    @classmethod
    def edit(cls, initial: WildcardPolicy, parent=None) -> WildcardPolicy:
        if _load_qt() is None:
            return initial
        instance = cls(initial, parent=parent)
        dialog = instance.dialog
        accepted = _exec_modal(dialog, instance._qt)
        result = instance.policy() if accepted else initial
        dialog.setParent(None)
        return result


class SettingsDialog:
    """Modal Qt dialog for persistent SigMaker settings."""

    _FORMAT_HINTS = {
        SignatureType.IDA: "Example - E8 ? ? ? ? 45 33 F6",
        SignatureType.x64Dbg: "Example - E8 ?? ?? ?? ?? 45 33 F6",
        SignatureType.Mask: "C byte array plus x/? string mask",
        SignatureType.BitMask: "C byte array plus bitmask",
    }

    def __init__(self, store, parent=None) -> None:
        self._store = store
        self._qt = _load_qt()
        if self._qt is None:
            raise RuntimeError("Qt is unavailable")
        W, G, C = self._qt
        self._pending = store.load()
        self.dialog = dialog = W.QDialog(parent)
        dialog.setObjectName("sigmakerSettings")
        dialog.setWindowTitle("SigMaker Settings")
        _apply_dialog_theme(dialog, self._qt)
        outer = W.QVBoxLayout(dialog)
        outer.setContentsMargins(14, 12, 14, 12)
        outer.setSpacing(10)

        def check(text: str, tip: str, value: bool):
            box = W.QCheckBox(text)
            box.setToolTip(tip)
            box.setChecked(value)
            return box

        def spin(value: int, minimum: int, tip: str):
            box = W.QSpinBox()
            box.setRange(minimum, _MAX_CACHE_MIB)
            box.setValue(value)
            box.setToolTip(tip)
            return box

        quality = W.QGroupBox("Signature quality")
        ql = W.QVBoxLayout(quality)
        ql.setSpacing(5)
        self.wildcard_operands = check(
            "Wildcard operands",
            "Enable wildcarding for operands to improve signature stability",
            self._pending.wildcard_operands,
        )
        self.wildcard_optimized = check(
            "Wildcard combined instructions",
            "Wildcard the whole instruction when the operand is encoded into the operator",
            self._pending.wildcard_optimized,
        )
        self.operand_types = W.QPushButton("Operand types…")
        self.operand_types.setAutoDefault(False)
        self.operand_types.clicked.connect(self._on_operand_types)
        ql.addWidget(self.wildcard_operands)
        ql.addWidget(self.wildcard_optimized)
        btn_row = W.QHBoxLayout()
        btn_row.addWidget(self.operand_types)
        btn_row.addStretch(1)
        ql.addLayout(btn_row)
        outer.addWidget(quality)

        scope = W.QGroupBox("Scope")
        sl = W.QVBoxLayout(scope)
        sl.setSpacing(5)
        self.continue_outside = check(
            "Continue past function end",
            "Don't stop signature generation when reaching the end of the function",
            self._pending.continue_outside_of_function,
        )
        self.scope_segment = check(
            "Limit to containing segment",
            "Scope uniqueness and search to the segment containing the anchor",
            self._pending.scope_to_segment,
        )
        sl.addWidget(self.continue_outside)
        sl.addWidget(self.scope_segment)
        outer.addWidget(scope)

        fmt_box = W.QGroupBox("Preferred output format")
        fl = W.QVBoxLayout(fmt_box)
        fl.setSpacing(4)
        self._format_group = W.QButtonGroup(dialog)
        self.format_buttons = {}
        for index, fmt in enumerate(SignatureType):
            radio = W.QRadioButton(_FORMAT_LABELS[fmt])
            radio.setToolTip(self._FORMAT_HINTS[fmt])
            radio.setChecked(fmt == self._pending.preferred_format)
            self._format_group.addButton(radio, index)
            fl.addWidget(radio)
            self.format_buttons[fmt] = radio
        outer.addWidget(fmt_box)

        limits = W.QGroupBox("Limits and prompts")
        ll = W.QVBoxLayout(limits)
        ll.setSpacing(6)
        form = W.QFormLayout()
        form.setHorizontalSpacing(12)
        form.setVerticalSpacing(5)
        self.print_top_x = spin(
            self._pending.print_top_x,
            0,
            "Print top X shortest signatures when generating xref signatures",
        )
        self.max_single = spin(
            self._pending.max_single_signature_length,
            0,
            "Stop after reaching X bytes when generating a single signature",
        )
        self.max_xref = spin(
            self._pending.max_xref_signature_length,
            0,
            "Stop after reaching X bytes when generating xref signatures",
        )
        self.prompt_interval = spin(
            self._pending.prompt_interval,
            -1,
            "Seconds before the first 'Continue?' prompt fires; -1 disables it",
        )
        self.project_cache = spin(
            self._pending.project_cache_mib,
            0,
            "Keep complete snapshots up to this size in memory. Larger databases use live reads.",
        )
        form.addRow("Top X xref signatures:", self.print_top_x)
        form.addRow("Max single signature length:", self.max_single)
        form.addRow("Max xref signature length:", self.max_xref)
        form.addRow("Prompt interval (seconds):", self.prompt_interval)
        form.addRow("Project cache (MiB, 0 = off):", self.project_cache)
        ll.addLayout(form)
        self.enable_prompt = check(
            "Enable continue prompt",
            "Show periodic 'Continue?' prompts while generating",
            self._pending.enable_continue_prompt,
        )
        self.output_partial = check(
            "Output partial signature on cancel",
            "When canceling a unique-signature search, output the partial signature with match count",
            self._pending.output_partial_on_cancel,
        )
        ll.addWidget(self.enable_prompt)
        ll.addWidget(self.output_partial)
        outer.addWidget(limits)

        summary, detail = _simd_status_text()
        self.status_label = W.QLabel(summary)
        self.status_label.setTextFormat(C.Qt.TextFormat.PlainText)
        self.status_label.setTextInteractionFlags(
            C.Qt.TextInteractionFlag.TextSelectableByMouse
        )
        if detail:
            self.status_label.setToolTip(_plain_tooltip(detail))
        outer.addWidget(self.status_label)

        buttons = W.QDialogButtonBox(
            W.QDialogButtonBox.StandardButton.Ok
            | W.QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        outer.addWidget(buttons)

    def _on_operand_types(self) -> None:
        initial = self._pending.operand_policy()
        policy = WildcardOperandsDialog.edit(initial, parent=self.dialog)
        if policy != initial:
            self._pending = self._pending.with_policy(policy)

    def save(self) -> None:
        fmt_index = self._format_group.checkedId()
        fmt = SignatureType.at(fmt_index) if fmt_index >= 0 else self._pending.preferred_format
        self._store.save(
            dataclasses.replace(
                self._pending,
                wildcard_operands=self.wildcard_operands.isChecked(),
                wildcard_optimized=self.wildcard_optimized.isChecked(),
                continue_outside_of_function=self.continue_outside.isChecked(),
                scope_to_segment=self.scope_segment.isChecked(),
                enable_continue_prompt=self.enable_prompt.isChecked(),
                output_partial_on_cancel=self.output_partial.isChecked(),
                preferred_format=fmt,
                print_top_x=int(self.print_top_x.value()),
                max_single_signature_length=int(self.max_single.value()),
                max_xref_signature_length=int(self.max_xref.value()),
                prompt_interval=int(self.prompt_interval.value()),
                project_cache_mib=int(self.project_cache.value()),
            )
        )
        if self._pending.wildcard_policy_mask != _SETTINGS_UNSET_MASK:
            WildcardPolicy.set_current(self._pending.operand_policy())

    @classmethod
    def edit(cls, store, parent=None) -> bool:
        if _load_qt() is None:
            return False
        instance = cls(store, parent=parent)
        dialog = instance.dialog
        accepted = _exec_modal(dialog, instance._qt)
        if accepted:
            instance.save()
        dialog.setParent(None)
        return accepted
