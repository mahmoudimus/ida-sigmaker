# pragma: exclude file
from __future__ import annotations

import contextlib
import dataclasses
import os
import re
import time

import idaapi

from . import (
    _ProjectChunk,
    _ProjectEntry,
    _ProjectSnapshot,
    _SignatureProject,
    _Speedups,
    _apply_project_renames,
    _import_idb_project,
    _load_idb_project,
    _load_json_project,
    _plain_tooltip,
    _project_context,
    _project_idb_path,
    _project_python,
    _project_resolution_steps,
    _project_script,
    _project_segments,
    _save_idb_project,
    _save_json_project,
    _valid_project_name,
)


@dataclasses.dataclass(frozen=True)
class _ThemeColors:
    """Effective colors matching the dialog even under QSS-only themes."""

    dark: bool
    mismatched: bool
    alt_mismatch: bool
    base: str
    alt_base: str
    text: str
    button: str
    button_text: str
    mid: str
    midlight: str
    highlight: str
    highlighted_text: str
    link: str
    mid_color: object


def _mix_colors(G, first, second, weight: float):
    inv = 1.0 - weight
    return G.QColor(
        round(first.red() * inv + second.red() * weight),
        round(first.green() * inv + second.green() * weight),
        round(first.blue() * inv + second.blue() * weight),
    )


def _theme_colors(widget, qt) -> _ThemeColors:
    W, G, _ = qt
    widget.ensurePolished()
    pal = widget.palette()
    app = W.QApplication.instance()
    app_pal = app.palette() if app is not None else pal
    Role = G.QPalette.ColorRole

    win = pal.color(Role.Window)
    if win.alpha() == 0:
        win = app_pal.color(Role.Window)
    wtxt = pal.color(Role.WindowText)
    if wtxt.alpha() == 0:
        wtxt = app_pal.color(Role.WindowText)

    dark = win.lightness() < wtxt.lightness()
    app_base = app_pal.color(Role.Base)
    app_alt = app_pal.color(Role.AlternateBase)
    app_text = app_pal.color(Role.Text)
    app_btn = app_pal.color(Role.Button)
    app_btxt = app_pal.color(Role.ButtonText)
    app_mid = app_pal.color(Role.Mid)
    app_hi = app_pal.color(Role.Highlight)
    app_hi_txt = app_pal.color(Role.HighlightedText)
    app_link = app_pal.color(Role.Link)

    # Some IDA themes (e.g. IDA 9.1 on Windows, custom CSS themes) style
    # widgets via QSS while leaving QApplication.palette() on the OS light
    # theme. palette(...) in widget stylesheets resolves against
    # QApplication.palette(), so detect polarity disagreement and synthesize
    # matching colors from the dialog's polished window/text roles.
    mismatched = (
        dark != (app_base.lightness() < 128)
        or dark != (app_btn.lightness() < 128)
        or dark != (app_btn.lightness() < app_btxt.lightness())
        or dark != (app_base.lightness() < app_text.lightness())
    )
    alt_mismatch = dark != (app_alt.lightness() < 128)

    if mismatched:
        if dark:
            base_c = win.lighter(118) if win.lightness() < 20 else win.darker(115)
            alt_c = _mix_colors(G, win, wtxt, 0.06)
            btn_c = _mix_colors(G, win, wtxt, 0.10)
            mid_c = _mix_colors(G, win, wtxt, 0.28)
            midlight_c = _mix_colors(G, win, wtxt, 0.16)
            link_c = (
                app_link
                if abs(app_link.lightness() - base_c.lightness()) >= 70
                else G.QColor("#7cb7ff")
            )
            hi_fallback, hi_txt_fallback = G.QColor("#2f6fb3"), G.QColor("#ffffff")
        else:
            base_c = win.lighter(108)
            alt_c = _mix_colors(G, win, wtxt, 0.05)
            btn_c = _mix_colors(G, win, wtxt, 0.08)
            mid_c = _mix_colors(G, win, wtxt, 0.25)
            midlight_c = _mix_colors(G, win, wtxt, 0.12)
            link_c = (
                app_link
                if abs(app_link.lightness() - base_c.lightness()) >= 70
                else G.QColor("#0a58ca")
            )
            hi_fallback, hi_txt_fallback = G.QColor("#0078d4"), G.QColor("#ffffff")

        if (
            abs(app_hi.lightness() - app_hi_txt.lightness()) >= 80
            and abs(app_hi.lightness() - base_c.lightness()) >= 25
        ):
            hi_c, hi_txt_c = app_hi, app_hi_txt
        else:
            hi_c, hi_txt_c = hi_fallback, hi_txt_fallback

        return _ThemeColors(
            dark=dark,
            mismatched=True,
            alt_mismatch=True,
            base=base_c.name(),
            alt_base=alt_c.name(),
            text=wtxt.name(),
            button=btn_c.name(),
            button_text=wtxt.name(),
            mid=mid_c.name(),
            midlight=midlight_c.name(),
            highlight=hi_c.name(),
            highlighted_text=hi_txt_c.name(),
            link=link_c.name(),
            mid_color=mid_c,
        )

    alt_hex = (
        _mix_colors(G, win, wtxt, 0.06 if dark else 0.05).name()
        if alt_mismatch
        else app_alt.name()
    )
    return _ThemeColors(
        dark=dark,
        mismatched=False,
        alt_mismatch=alt_mismatch,
        base="palette(base)",
        alt_base=alt_hex,
        text="palette(text)",
        button="palette(button)",
        button_text="palette(button-text)",
        mid="palette(mid)",
        midlight="palette(midlight)",
        highlight="palette(highlight)",
        highlighted_text="palette(highlighted-text)",
        link="palette(link)",
        mid_color=app_mid,
    )


def _project_worker_types(C):
    """Build the Qt bridge lazily so standalone embedders need no Qt."""
    signal = getattr(C, "Signal", None) or C.pyqtSignal
    slot = getattr(C, "Slot", None) or C.pyqtSlot

    class Events(C.QObject):
        update = signal(object, object)

    class Receiver(C.QObject):
        def __init__(self, page):
            super().__init__(page.widget)
            self.page = page

        @slot(object, object)
        def receive(self, token, result):
            self.page.worker_update(token, result)

    class Worker(C.QRunnable):
        def __init__(self, work, token, events):
            super().__init__()
            self.work = work
            self.token = token
            self.events = events

        def run(self):
            # No IDA calls or widgets here. Only one chunk is in flight per
            # job, and only its owner may resume the corresponding generator.
            if self.token.is_set():
                return
            result = None
            try:
                deadline = time.monotonic() + 0.1
                for message in self.work.scan():
                    if self.token.is_set():
                        return
                    if time.monotonic() >= deadline:
                        self.events.update.emit(self.token, message)
                        deadline = time.monotonic() + 0.1
            except Exception as exc:
                result = exc
            if not self.token.is_set():
                self.events.update.emit(self.token, result)

    return Events, Receiver, Worker


@dataclasses.dataclass(frozen=True, slots=True)
class _ProjectRead:
    """Database state at the start of one resolution, including live reads."""

    revision: int | None
    generation: int
    snapshot: _ProjectSnapshot | None


class _ProjectCache:
    """Watch one open IDB and retain only complete, verified snapshots."""

    def __init__(self):
        self.snapshot = None
        self.limit = 0
        self.database_hooks = self.undo_hooks = None
        self.generation = 0

    @staticmethod
    def revision():
        try:
            value = idaapi.inf_get_database_change_count()
            return value if type(value) is int else None
        except Exception:
            return None

    def invalidate(self):
        self.snapshot = None
        self.generation += 1

    def drop_hooks(self):
        self.invalidate()
        for hook in (self.database_hooks, self.undo_hooks):
            if hook is not None:
                with contextlib.suppress(Exception):
                    hook.unhook()
        self.database_hooks = self.undo_hooks = None

    def watch_database(self):
        if self.database_hooks is not None:
            return True
        try:
            if not all(
                callable(getattr(base, event, None))
                for base, event in (
                    (idaapi.IDB_Hooks, "byte_patched"),
                    (idaapi.IDB_Hooks, "closebase"),
                    (idaapi.IDP_Hooks, "ev_replaying_undo"),
                    (idaapi.IDP_Hooks, "ev_ending_undo"),
                )
            ):
                return False

            cache = self

            class DatabaseHooks(idaapi.IDB_Hooks):
                def changed(self, *_):
                    cache.invalidate()

                byte_patched = closebase = allsegs_moved = changed
                segm_added = segm_deleted = segm_moved = changed
                segm_start_changed = segm_end_changed = changed
                segment_added = segment_deleted = segment_moved = changed
                segment_start_changed = segment_end_changed = changed

            class UndoHooks(idaapi.IDP_Hooks):
                def ev_replaying_undo(self, *_):
                    cache.invalidate()
                    return 0

                ev_ending_undo = ev_replaying_undo

            self.database_hooks = DatabaseHooks()
            self.undo_hooks = UndoHooks()
            if self.database_hooks.hook() and self.undo_hooks.hook():
                return True
        except Exception:
            pass
        self.drop_hooks()
        return False

    @staticmethod
    def static_database():
        try:
            return not idaapi.is_debugger_on()
        except Exception:
            return False

    def set_limit(self, mib):
        self.limit = mib * 1024**2
        if self.snapshot and not self.snapshot.fits(self.limit):
            self.snapshot = None

    def begin(self, *, reuse_mib=None, restoring=False):
        revision = self.revision()
        snapshot = None
        if not restoring:
            # Apply and script preflights discard cached bytes and read live.
            self.set_limit(reuse_mib or 0)
            snapshot = self.prepare_snapshot(revision)
        return _ProjectRead(revision, self.generation, snapshot)

    def prepare_snapshot(self, revision):
        # Patches alone miss put_bytes and revert_byte. Undo can restore a
        # previous revision, so both a counter and notifications are required.
        if self.limit <= 0 or revision is None or not self.static_database() or not self.watch_database():
            self.snapshot = None
            return None
        layout = tuple(_project_segments())
        if self.snapshot and self.snapshot.revision == revision and self.snapshot.layout == layout:
            return self.snapshot
        self.snapshot = None
        snapshot = _ProjectSnapshot(revision, layout)
        return snapshot if snapshot.fits(self.limit) else None

    def validate(self, read, *, final=False, same_database=True):
        snapshot = read.snapshot
        if (
            not same_database
            or read.generation != self.generation
            or read.revision != self.revision()
            or (snapshot and not self.static_database())
            or (final and snapshot and snapshot.layout != tuple(_project_segments()))
        ):
            self.invalidate()
            raise ValueError("Database changed. Resolve and review again.")

    def retain(self, read):
        # Settings and database notifications can change during publication.
        snapshot = read.snapshot
        if (
            snapshot and snapshot.complete
            and snapshot.fits(self.limit)
            and read.generation == self.generation
        ):
            self.snapshot = snapshot


def _project_help_button(W, G, C):
    # Embed the 16px question_block GIF so the standalone plugin works offline.
    gif = C.QByteArray.fromBase64(
        b"R0lGODlhEAAQAPIFAIhYGNigOOjw+PjYIAAAAP///wAAAAAAACH/C05FVFNDQVBF"
        b"Mi4wAwEAAAAh+QQFEAAFACwAAAAAEAAQAAADT1hF3M5qiRmqrYBIMR4bGMMRUzkR"
        b"YEaSpkkEasAKTfmq42PDTDD8s1Oq9+vYUMNXsfMp8pRAmzNWnCGTlWoT9ARcvpjM"
        b"AkAum8kahcejSAAAIfkEBBAAAAAsAgACAAwACwAAAyAos0zurIk54yCUtkvfvg+0"
        b"EBFWjaVmNeJqKis3BTFIJAAh+QQEEAAAACwBAAIADQALAAADJShC096EqPXgnMxJ"
        b"FfDbF6VFRLdkEBREA9qqVTysskbXLRDgTQIAIfkEBBAAAAAsAQACAA0ACwAAAyYo"
        b"Qjz+IahJHpzUjsjyqNtCeGCEgZ9jilYZNBokLbE6o1oE4FaUAAA7"
    )

    class HelpButton(W.QToolButton):
        def __init__(self):
            super().__init__()
            self.data = C.QBuffer(self)
            self.data.setData(gif)
            self.data.open(C.QIODevice.OpenModeFlag.ReadOnly)
            self.movie = G.QMovie(self.data, b"gif", self)
            self.movie.frameChanged.connect(self.update_icon)

        def update_icon(self, frame):
            self.setIcon(G.QIcon(self.movie.currentPixmap()))

        def showEvent(self, event):
            super().showEvent(event)
            if self.movie.isValid():
                self.movie.start()
            else:
                self.setText("Guide")

        def hideEvent(self, event):
            self.movie.stop()
            super().hideEvent(event)

    return HelpButton()


class _ProjectPage:
    """Session, import preview and explicit rename review in the Project tab."""

    def __init__(self, host, widget):
        W, _, C = host._qt
        self.host = host
        self.widget = widget
        self.project = self.incoming = self.stop = None
        self.rows = []
        self.key = None
        self.saved = self.reviewing = self.default_function = False
        self.timer = C.QTimer(widget)
        self.timer.timeout.connect(self.poll)
        Events, Receiver, self.Worker = _project_worker_types(C)
        self.events_out = Events()
        self.receiver = Receiver(self)
        self.events_out.update.connect(
            self.receiver.receive, C.Qt.ConnectionType.QueuedConnection
        )
        self.job = self.token = None
        self.cache = _ProjectCache()
        self.read = None
        self.scanning = False
        self.outcome = ""
        self.displayed = None
        self.closed = False
        widget.destroyed.connect(self.close)
        layout = W.QVBoxLayout(widget)
        layout.setSpacing(4)
        layout.setContentsMargins(8, 8, 8, 8)

        def bar():
            line = W.QHBoxLayout()
            layout.addLayout(line)
            return line

        def action(line, label, callback):
            button = host._button(label, lambda: self.run(callback))
            line.addWidget(button)
            return button

        self.title = host._label("")
        font = self.title.font()
        font.setBold(True)
        title_font = self.title.font()
        title_font.setBold(True)
        if title_font.pointSizeF() > 0:
            title_font.setPointSizeF(title_font.pointSizeF() * 1.22)
        self.title.setFont(title_font)
        header = bar()
        header.addWidget(self.title, 1)
        theme = getattr(host, "_theme", None)
        if not isinstance(theme, _ThemeColors):
            theme = None
        self.project_help = _project_help_button(*host._qt)
        self.project_help.setStyleSheet(
            "QToolButton { background: transparent; border: 1px solid transparent;"
            " border-radius: 3px; }"
            f"QToolButton:hover, QToolButton:focus {{ border-color: {theme.highlight if theme else 'palette(highlight)'}; }}"
        )
        self.project_help.setAccessibleName("Project help")
        self.project_help.setToolTip(
            "A project saves named signatures so you can carry names across builds. "
            "Click for a walkthrough."
        )
        self.project_help.clicked.connect(self.show_project_help)
        header.addWidget(self.project_help)
        self.empty = host._label(
            "Starting from scratch? Use Create → Add to project… after generating a signature."
        )
        self.intro = host._label("Save named signatures in one build and find the same code in another.")
        layout.addWidget(self.intro)
        line = bar()
        self.from_db = action(line, "Import from another IDB…", self.choose_idb)
        self.from_json = action(line, "Import JSON…", self.choose_json)
        self.table = action(line, "Named table…", self.edit_table)
        self.toolbar = line

        def panel():
            frame = W.QFrame()
            frame.setObjectName("sigmakerProjectPanel")
            base = theme.base if theme else "palette(base)"
            mid = theme.mid if theme else "palette(mid)"
            text = theme.text if theme else "palette(text)"
            frame.setStyleSheet(
                f"QFrame#sigmakerProjectPanel {{ background: {base}; color: {text};"
                f" border: 1px solid {mid}; border-radius: 8px; }}"
                f" QFrame#sigmakerProjectPanel QLabel {{ background: transparent; color: {text}; }}"
            )
            return frame

        self.choices = panel()
        self.grid = W.QGridLayout(self.choices)
        self.grid.setContentsMargins(16, 13, 16, 13)
        self.grid.setVerticalSpacing(9)
        self.grid.setHorizontalSpacing(12)
        self.grid.setColumnStretch(0, 1)
        for i, (heading, detail) in enumerate(
            (
                (
                    "Previous database",
                    "Read a saved project from a trusted IDB.",
                ),
                ("Portable project", "Review signatures from a SigMaker JSON export."),
                (
                    "Named table",
                    "Paste names and patterns, one per line.",
                ),
            )
        ):
            if i:
                divider = W.QFrame()
                divider.setFixedHeight(1)
                divider.setStyleSheet(
                    f"background: {theme.midlight if theme else 'palette(midlight)'};"
                )
                self.grid.addWidget(divider, 2 * i - 1, 0, 1, 2)
            group = W.QVBoxLayout()
            group.setSpacing(2)
            label = host._label(heading)
            label.setFont(font)
            group.addWidget(label)
            group.addWidget(host._label(detail))
            self.grid.addLayout(group, 2 * i, 0)
        layout.addWidget(self.choices)
        layout.addWidget(self.empty)
        self.unavailable = host._label("IDALib unavailable. Use a JSON export instead.")
        layout.addWidget(self.unavailable)
        line = bar()
        self.mode_label = W.QLabel("Rename")
        self.mode_label.setFont(font)
        line.addWidget(self.mode_label)
        self.modes = W.QButtonGroup(widget)
        segment = W.QHBoxLayout()
        segment.setSpacing(0)
        line.addLayout(segment)
        self.matched_button = action(segment, "Matched address", lambda: self.switch_mode(False))
        self.function_button = action(segment, "Containing function", lambda: self.switch_mode(True))
        for button, side in ((self.matched_button, "left"), (self.function_button, "right")):
            button.setCheckable(True)
            self.modes.addButton(button)
            mid = theme.mid if theme else "palette(mid)"
            highlight = theme.highlight if theme else "palette(highlight)"
            hi_text = theme.highlighted_text if theme else "palette(highlighted-text)"
            button.setStyleSheet(
                f"QPushButton {{ padding: 5px 10px; border: 1px solid {mid};"
                f" border-top-{side}-radius: 5px; border-bottom-{side}-radius: 5px; }}"
                f"QPushButton:hover, QPushButton:focus {{ border-color: {highlight}; }}"
                f"QPushButton:checked {{ background: {highlight}; color: {hi_text}; }}"
            )
        self.matched_button.setChecked(True)
        self.filter = W.QComboBox()
        self.filter.currentIndexChanged.connect(self.filter_rows)
        line.addWidget(self.filter)
        line.addStretch()
        self.name_help = action(line, "Name help…", self.show_name_help)
        self.name_help.hide()
        self.resolve = action(line, "Resolve all", self.refresh)
        self.tree = W.QTreeWidget()
        host._style_tree(self.tree, theme)
        self.tree.setColumnCount(5)
        self.tree.currentItemChanged.connect(self.detail)
        self.tree.itemChanged.connect(self.count)
        layout.addWidget(self.tree, 1)
        self.card = panel()
        detail = W.QVBoxLayout(self.card)
        detail.setContentsMargins(8, 3, 8, 3)
        detail.setSpacing(2)
        summary_row = W.QHBoxLayout()
        summary_row.setSpacing(6)
        self.summary = host._label("")
        self.summary.setFont(host._mono)
        self.summary.setWordWrap(False)
        summary_row.addWidget(self.summary, 1)
        self.target_label = W.QLabel("Target")
        self.target_mode = W.QComboBox()
        self.target_mode.addItem("Default", None)
        self.target_mode.addItem("Matched address", False)
        self.target_mode.addItem("Containing function", True)
        self.target_mode.setToolTip(
            "Override whether this signature names the matched address or its containing function."
        )
        self.target_mode.currentIndexChanged.connect(
            lambda _=0: self.run(self.set_entry_target)
        )
        self.target_label.hide()
        self.target_mode.hide()
        summary_row.addWidget(self.target_label)
        summary_row.addWidget(self.target_mode)
        detail.addLayout(summary_row)
        self.explanation = host._label("")
        detail.addWidget(self.explanation)
        layout.addWidget(self.card)
        self.pattern = W.QLineEdit()
        self.pattern.setReadOnly(True)
        self.pattern.setFont(host._mono)
        layout.addWidget(self.pattern)
        self.override = W.QCheckBox(
            "Allow replacing existing user names (select each separately)"
        )
        self.override.toggled.connect(self.permissions)
        layout.addWidget(self.override)
        self.progress = W.QProgressBar()
        self.progress.setRange(0, 0)
        layout.addWidget(self.progress)
        self.gap = W.QWidget()
        layout.addWidget(self.gap, 1)
        self.note = host._label("")
        layout.addWidget(self.note)
        line = bar()
        self.cancel = action(line, "Cancel", self.dismiss)
        self.save = action(line, "Save to IDB", self.persist)
        self.export = action(line, "Export JSON…", self.export_json)
        line.addStretch()
        self.review = action(line, "Review renames…", self.start_review)
        self.accept = action(line, "Import into session", self.commit_import)
        self.script = action(line, "Preview IDAPython…", self.export_script)
        self.apply = action(line, "Apply", self.rename)

    def busy(self):
        return self.job is not None or self.stop is not None

    def run(self, fn):
        if self.closed or (self.busy() and fn != self.dismiss):
            return
        try:
            if self.key != self.database():
                self.open()
                return
            fn()
        except Exception as exc:
            self.note.setText(str(exc))

    @staticmethod
    def database():
        return (_project_idb_path(), *_project_context())

    def open(self):
        try:
            key = self.database()
            if key == self.key:
                return
            self.abort()
            self.cache.drop_hooks()
            self.key = key
            self.reviewing = self.saved = False
            self.incoming = self.project = None
            session = vars(self.host._plugin).get("_project_session")
            if session and session[0] == key:
                _, self.project, self.saved, self.rows = session
                self.render()
            else:
                self.host._plugin._project_session = None
                self.rows = []
                try:
                    self.project = _load_idb_project()
                    self.saved = self.project is not None
                    self.render()
                    if self.project:
                        self.refresh()
                except Exception as exc:
                    self.render()
                    self.note.setText(f"Could not load saved signatures. {exc}")
        except Exception as exc:
            self.key = None
            self.abort()
            self.displayed = None
            self.tree.clear()
            self.note.setText(str(exc))

    def resolving(self, active):
        # Keep the previous table, filter and checked rows intact until publication.
        for control, enabled in self.controls:
            control.setEnabled(enabled and not active)
        self.progress.setVisible(active)
        self.cancel.setVisible(active or self.reviewing or self.incoming is not None)
        self.cancel.setText("Cancel resolution" if active else "Cancel")

    def begin(
        self, project, complete, *, table=False, review=False, cached=None, outcome="", function=False
    ):
        if self.closed or self.job is not None or self.stop is not None:
            return
        if self.database() != self.key:
            self.open()
            return
        reuse_mib = None
        if table and cached is None:
            reuse_mib = self.host._plugin._settings_store.load().project_cache_mib
        self.read = self.cache.begin(reuse_mib=reuse_mib, restoring=cached is not None)
        self.controls = [
            (control, control.isEnabled())
            for control in (
                self.from_db,
                self.from_json,
                self.table,
                self.filter,
                self.matched_button,
                self.function_button,
                self.resolve,
                self.tree,
                self.name_help,
                self.override,
                self.save,
                self.export,
                self.review,
                self.accept,
                self.script,
                self.apply,
            )
        ]
        import threading

        # Context-local backends must be captured here, before dispatch.
        native = _Speedups.current().module
        if getattr(native, "SCAN_BYTES_RELEASES_GIL", False) is not True:
            native = None
        self.token = threading.Event()
        self.outcome = outcome
        self.job = self.steps(project, table, review, cached, native, function)
        self.complete = complete
        self.resolving(True)
        self.note.setText(outcome + "Resolving signatures…")
        self.timer.start(1)

    def steps(self, project, table, review, cached, native, function):
        rows = cached
        if rows is None:
            rows = yield from _project_resolution_steps(
                project, background=True, native=native, snapshot=self.read.snapshot,
                function=function,
            )
        if not table:
            return (rows,)
        items = []
        for i, row in enumerate(rows):
            items.append(self.make_item(row, review))
            yield f"Preparing results · {i+1} of {len(rows)}"
        return rows, items

    def worker_update(self, token, result):
        if self.closed or token is not self.token:
            return
        if isinstance(result, str):
            self.note.setText(self.outcome + result)
            return
        self.scanning = False
        if result is not None:
            self.failed(result)
            return
        self.poll()

    def advance(self):
        job = self.job
        if self.key != self.database():
            self.open()
            return
        self.cache.validate(self.read)
        # Only preparation, classification and widget creation are batched
        # on the main thread. Worker completion drives the next IDA read.
        deadline = time.monotonic() + 0.004
        for _ in range(64):
            try:
                message = next(job)
            except StopIteration as done:
                if self.job is not job:
                    return
                self.finish_resolution(done.value)
                return
            if self.job is not job:
                return
            if isinstance(message, _ProjectChunk):
                self.timer.stop()
                self.scanning = True
                self.note.setText(self.outcome + f"Scanning {message.address:#x}")
                worker = self.Worker(message, self.token, self.events_out)
                self.host._qt[2].QThreadPool.globalInstance().start(worker)
                return
            if time.monotonic() >= deadline:
                break
        self.note.setText(self.outcome + message)
        self.timer.start(1)

    def finish_resolution(self, results):
        read = self.read
        self.cache.validate(read, final=True, same_database=self.key == self.database())
        complete = self.complete
        self.abort()
        complete(*results)
        self.cache.retain(read)

    def set_project(self, project, saved=False, *, resolved=False):
        def publish(rows, items):
            self.rows = rows
            self.project = project
            self.saved = saved
            self.reviewing = False
            self.incoming = None
            self.render(items)

        if resolved:
            publish(self.rows, None)
        else:
            self.begin(project, publish, table=True)

    def refresh(self, message="", *, cached=None):
        def publish(rows, items):
            self.rows = rows
            self.render(items)
            if message:
                self.note.setText(message)

        self.begin(
            self.incoming or self.project,
            publish,
            table=True,
            cached=cached,
            outcome=f"{message} " if message else "",
        )

    @staticmethod
    def short(name):
        return re.sub(r" \([0-9a-f]{32}\)$", "", name)

    def render(self, items=None):
        if items is None and self.rows is not self.displayed and len(self.rows) > 128:
            # Restoring a session can require thousands of detached Qt items.
            cached, self.rows = self.rows, []
            self.render([])
            self.refresh(cached=cached)
            return
        self.render_controls()
        if self.rows is not self.displayed:
            self.render_rows(items)

    def heading(self, current):
        _, source, arch = self.key
        build = self.short(source)
        if self.stop is not None:
            return "Reading project", "Reading a temporary copy…"
        if self.incoming:
            ready = sum(row.eligible(False) for row in self.rows)
            return (
                f"Review import · {self.short(current.name)} · {self.short(current.source)} "
                f"({current.architecture}) → {build} ({arch})",
                f"{ready} of {len(self.rows)} ready for rename review. "
                "Import replaces the session only. Save to this IDB separately.",
            )
        if self.reviewing:
            return (
                f"Review renames · {build}",
                "Review the checked names, then choose Apply to rename them in this IDB.",
            )
        if not current:
            return (
                "Carry names across builds",
                f"No project saved in this IDB · {build} · {arch}",
            )
        message = "Saved in this IDB." if self.saved else "Session only. Closing this IDB clears the working copy."
        return f"{self.short(current.name)} · {build} · {arch}", message

    def render_controls(self):
        current = self.incoming or self.project
        busy = self.stop is not None
        home = not (busy or self.reviewing or self.incoming)
        populated = current is not None and not busy
        empty = home and not current
        if home:
            self.host._plugin._project_session = (
                self.key,
                self.project,
                self.saved,
                self.rows,
            )
        source = self.key[1]
        title, message = self.heading(current)
        self.title.setToolTip(_plain_tooltip(f"{current.source} → {source}" if current else source))
        self.title.setText(title)
        self.note.setText(message)
        self.intro.setVisible(empty)
        self.empty.setVisible(empty)
        self.choices.setVisible(empty)
        self.gap.setVisible(not populated)
        for i, button in enumerate((self.from_db, self.from_json, self.table)):
            if empty:
                if self.grid.indexOf(button) < 0:
                    self.grid.addWidget(button, 2 * i, 1)
            elif self.toolbar.indexOf(button) < 0:
                self.toolbar.addWidget(button)
            button.setVisible(home)
        available = home and bool(_project_python())
        self.from_db.setEnabled(available)
        self.unavailable.setVisible(home and not available)
        for button in (self.save, self.export, self.review):
            button.setVisible(home and populated)
        self.review.setEnabled(bool(current and current.entries))
        self.resolve.setVisible(populated and not self.reviewing)
        self.filter.setVisible(populated and not self.reviewing)
        self.tree.setVisible(populated)
        self.pattern.setVisible(populated)
        self.name_help.setVisible(self.rejected_name() is not None)
        self.progress.setVisible(busy)
        self.cancel.setVisible(not home)
        self.cancel.setText("Cancel import" if busy else "Cancel")
        self.accept.setVisible(self.incoming is not None)
        for control in (
            self.script, self.apply, self.override, self.mode_label,
            self.matched_button, self.function_button, self.card,
        ):
            control.setVisible(self.reviewing)
        if not self.reviewing:
            self.matched_button.setChecked(True)
        # Reflow the footer after swapping actions, before the first frame.
        self.widget.layout().activate()

    def render_rows(self, items):
        self.displayed = self.rows
        self.tree.clear()
        self.tree.setHeaderLabels(
            ["Proposed name", "Match", "Rename at", "Current name", "Decision"]
            if self.reviewing else ["Signature", "Address", "Current name", "Match", "Decision"]
        )
        self.override.blockSignals(True)
        self.override.setChecked(False)
        self.override.blockSignals(False)
        self.tree.blockSignals(True)
        if items is None:
            items = [self.make_item(row, self.reviewing) for row in self.rows]
        self.tree.addTopLevelItems(items)
        self.tree.blockSignals(False)
        # Keep Decision visible. Long names have full tooltips and the user
        # can still resize individual columns after the initial fit.
        names = (0, 3 if self.reviewing else 2)
        for col in range(4):
            self.tree.resizeColumnToContents(col)
        # Rows may not have triggered the vertical scrollbar yet. Reserve its
        # native width once, even when replacing an already scrollable table.
        scrollbar_width = self.tree.verticalScrollBar().sizeHint().width()
        available = self.tree.maximumViewportSize().width() - scrollbar_width
        available -= sum(self.tree.columnWidth(i) for i in range(4) if i not in names)
        decision = min(160, max(100, self.tree.sizeHintForColumn(4)))
        self.tree.setColumnWidth(4, decision)
        budget = available - decision
        for remaining, col in zip((2, 1), sorted(names, key=self.tree.columnWidth)):
            width = min(self.tree.columnWidth(col), max(100, budget // remaining))
            self.tree.setColumnWidth(col, width)
            budget -= width
        self.filter.blockSignals(True)
        self.filter.clear()
        self.filter.addItem(f"All ({len(self.rows)})", "")
        for status in ("Unique", "Ambiguous", "Missing", "Invalid"):
            count = sum(r.status == status for r in self.rows)
            if count:
                self.filter.addItem(f"{status} ({count})", status)
        self.filter.blockSignals(False)
        if self.rows:
            self.tree.setCurrentItem(self.tree.topLevelItem(0))
        if self.reviewing:
            self.count()

    def make_item(self, row, review):
        W, _, C = self.host._qt
        address = hex(row.matches[0]) if len(row.matches) == 1 else "—"
        status = "Ambiguous (2+)" if len(row.matches) > 1 else row.status
        if review:
            match = f"0x{row.matches[0]:X}" if len(row.matches) == 1 else status
            destination = f"0x{row.rename_ea:X}" if row.rename_ea is not None else "—"
            fields = [row.entry.name, match, destination, row.current_name or "—", row.reason]
        else:
            fields = [row.entry.name, address, row.current_name, status, row.reason]
        item = W.QTreeWidgetItem(fields)
        for col in range(4 if review else 3):
            item.setFont(col, self.host._mono)
        for col, text in enumerate(fields):
            item.setToolTip(col, _plain_tooltip(text))
        if review:
            if row.eligible(False):
                # Changing destination invalidates every prior approval.
                state = C.Qt.CheckState.Unchecked if self.reviewing else C.Qt.CheckState.Checked
                item.setCheckState(0, state)
            else:
                item.setFlags(item.flags() & ~C.Qt.ItemFlag.ItemIsUserCheckable)
        return item

    def filter_rows(self):
        status = self.filter.currentData()
        first = None
        for i, row in enumerate(self.rows):
            item = self.tree.topLevelItem(i)
            hidden = bool(status and row.status != status)
            item.setHidden(hidden)
            if first is None and not hidden:
                first = item
        self.tree.setCurrentItem(first)

    def detail(self, item, previous):
        index = self.tree.indexOfTopLevelItem(item)
        self.pattern.setText(self.rows[index].entry.pattern if index >= 0 else "")
        self.pattern.setCursorPosition(0)
        if self.reviewing and index >= 0:
            row = self.rows[index]
            summary = f"{item.text(0)}  ·  {item.text(1)} → {item.text(2)}"
            self.summary.setText(summary)
            self.summary.setToolTip(_plain_tooltip(summary))
            self.explanation.setText(self.describe(row))
            self.target_mode.blockSignals(True)
            mode_index = self.target_mode.findData(row.entry.function)
            self.target_mode.setCurrentIndex(max(0, mode_index))
            self.target_mode.blockSignals(False)
            self.target_label.show()
            self.target_mode.show()
        else:
            self.summary.clear()
            self.explanation.clear()
            self.target_label.hide()
            self.target_mode.hide()
        self.name_help.setVisible(self.rejected_name() is not None)

    def set_entry_target(self):
        if not self.reviewing or self.project is None or self.displayed is not self.rows:
            return
        index = self.tree.indexOfTopLevelItem(self.tree.currentItem())
        if index < 0:
            return
        mode = self.target_mode.currentData()
        entry = self.rows[index].entry
        if entry.function == mode:
            return
        entries = list(self.project.entries)
        entries[index] = dataclasses.replace(entry, function=mode)
        self.project = dataclasses.replace(self.project, entries=tuple(entries))
        self.saved = False
        self.start_review(self.default_function)

    @staticmethod
    def describe(row):
        if not row.eligible(True):
            hint = {
                "No containing function": "Set Target to Matched address to name this location directly.",
                "Shared function tail": "Multiple functions share this code. Choose a different signature.",
                "Address conflict": "Multiple signatures point to the same destination.",
            }.get(row.reason, "")
            return f"No rename · {row.reason}. {hint}".rstrip()
        if row.function:
            delta = row.matches[0] - row.rename_ea
            effect = (
                f"Match {delta:+#x} from entry. Only the function will be renamed."
                if delta else "The match is at the function entry."
            )
        else:
            effect = "Names the match directly. Only a match at the entry renames a function."
        if row.entry.function is not None:
            effect += " Pinned for this entry."
        if not row.eligible(False):
            effect += " Replacing this user name requires approval."
        return effect

    def rejected_name(self):
        if self.tree.isHidden() or self.displayed is not self.rows:
            return None
        index = self.tree.indexOfTopLevelItem(self.tree.currentItem())
        if index >= 0 and self.rows[index].reason == "Invalid name":
            return self.rows[index].entry.name
        return None

    def show_project_help(self):
        W, _, C = self.host._qt
        dialog = W.QDialog(self.widget)
        dialog.setWindowTitle("Project help")
        dialog.setAttribute(C.Qt.WidgetAttribute.WA_DeleteOnClose)
        layout = W.QVBoxLayout(dialog)
        guide = W.QLabel(
            "<h3>Carry names across builds</h3>"
            "<p>A project is a collection of named signatures. Use it to find the same "
            "code in a new build, even when addresses change.</p>"
            "<p><b>1. Collect signatures</b><br>In Create, choose <b>Add to project…</b> "
            "and enter a name like Player::Tick. Use <b>Named table…</b> to paste several at once.</p>"
            "<p><b>2. Save before closing</b><br>Choose <b>Save to IDB</b> to keep the project "
            "in this database or <b>Export JSON…</b> for a portable copy.</p>"
            "<p><b>3. Open the new build</b><br>Import the previous IDB or JSON file. Check "
            "the matches, then choose <b>Import into session</b>. This leaves names unchanged.</p>"
            "<p><b>4. Check the addresses</b><br>Choose <b>Review renames…</b> and select "
            "the changes you want. <b>Apply</b> names the matched address by default. "
            "Choose <b>Containing function</b> to rename its entry instead. Changing "
            "the destination clears all checked names.</p>"
        )
        guide.setWordWrap(True)
        guide.setMinimumWidth(64 * guide.fontMetrics().averageCharWidth())
        guide.setMinimumHeight(guide.heightForWidth(guide.minimumWidth()))
        layout.addWidget(guide)
        layout.addWidget(self.host._button("Close", dialog.reject), 0, C.Qt.AlignmentFlag.AlignRight)
        dialog.open()

    def show_name_help(self):
        name = self.rejected_name()
        if name is None:
            return
        W, G, C = self.host._qt
        dialog = W.QDialog(self.widget)
        dialog.setObjectName("sigmakerNameHelp")
        dialog.setWindowTitle("Name help")
        dialog.setMinimumWidth(60 * dialog.fontMetrics().averageCharWidth())
        dialog.setAttribute(C.Qt.WidgetAttribute.WA_DeleteOnClose)
        layout = W.QVBoxLayout(dialog)

        def explain(text):
            label = W.QLabel()
            label.setTextFormat(C.Qt.TextFormat.PlainText)
            label.setWordWrap(True)
            label.setText(text)
            layout.addWidget(label)

        explain("IDA rejected this exact name. SigMaker kept the original in your project.")
        field = W.QLineEdit(name)
        field.setReadOnly(True)
        field.setCursorPosition(0)
        layout.addWidget(field)
        check = getattr(idaapi, "is_ident_cp", None)
        blocked = []
        if callable(check):
            try:
                for char in dict.fromkeys(name):
                    if not check(ord(char)):
                        blocked.append(f"{char!r} (U+{ord(char):04X})")
                        if len(blocked) == 5:
                            break
            except (TypeError, ValueError, RuntimeError, OverflowError):
                check = None
        if blocked:
            explain("IDA disallows " + ", ".join(blocked) + ".")
        else:
            explain("IDA may reserve the name or limit its length. Character settings may not help.")
        line = W.QHBoxLayout()
        if blocked or not callable(check):
            explain(
                "Review NameChars and MangleChars in your personal\n"
                "cfg/ida.cfg file.\nSigMaker never edits this file."
            )
            user = getattr(idaapi, "get_user_idadir", lambda: None)()
            if isinstance(user, str) and os.path.isdir(user):
                cfg = os.path.join(user, "cfg")
                folder = C.QUrl.fromLocalFile(cfg if os.path.isdir(cfg) else user)
                line.addWidget(
                    self.host._button("Open folder", lambda: G.QDesktopServices.openUrl(folder))
                )
            docs = C.QUrl("https://docs.hex-rays.com/core/user-interface/concepts/configuration-files")
            line.addWidget(
                self.host._button("Documentation", lambda: G.QDesktopServices.openUrl(docs))
            )
        layout.addLayout(line)
        line.addStretch()
        line.addWidget(self.host._button("Close", dialog.reject))
        dialog.open()

    def preview(self, project):
        def publish(rows, items):
            self.incoming = project
            self.rows = rows
            self.render(items)

        self.begin(project, publish, table=True)

    def commit_import(self):
        self.set_project(self.incoming, resolved=True)

    def dismiss(self):
        if self.job is not None:
            outcome = self.outcome
            self.abort()
            self.note.setText(outcome + "Resolution cancelled.")
            return
        self.abort()
        self.reviewing = False
        self.incoming = None
        session = vars(self.host._plugin).get("_project_session")
        self.rows = session[3] if session and session[0] == self.key else []
        self.render()

    def add_signature(self):
        editor = self.host._editor
        pattern = format(editor._signature, "ida")
        name, ok = self.host._qt[0].QInputDialog.getText(
            self.widget, "Add to project", "Signature name"
        )
        if ok:
            if self.job is not None or self.stop is not None:
                self.host._tabs.setCurrentIndex(2)
                self.note.setText(
                    "Finish or cancel the current operation before adding."
                )
                return
            self.host._tabs.setCurrentIndex(2)
            # Opening the tab may have started a scan of the saved project.
            self.abort()
            self.run(lambda: self.append(name, pattern))

    def append(self, name, pattern):
        if not _valid_project_name(name):
            raise ValueError("Enter a nonblank name of up to 16,384 printable characters.")
        _, build, arch = self.key
        entries = self.project.entries if self.project else ()
        title = self.project.name if self.project else self.short(build)
        entry = _ProjectEntry(name, pattern)
        updated = _SignatureProject(title, build, arch, (*entries, entry))
        updated.to_bytes()
        self.set_project(updated)

    def edit_table(self):
        text, ok = self.host._qt[0].QInputDialog.getMultiLineText(
            self.widget,
            "Named signature table",
            'One per line. Use JSON quotes for complex names, e.g. "Player::operator==" = 48 8B ? 90',
            self.project.table() if self.project else "",
        )
        if ok:
            self.preview(_SignatureProject.from_table(text))

    def choose_json(self):
        path, _ = self.host._qt[0].QFileDialog.getOpenFileName(
            self.widget, "Import project", "", "SigMaker JSON (*.json)"
        )
        if path:
            self.preview(_load_json_project(path))

    def choose_idb(self):
        path, _ = self.host._qt[0].QFileDialog.getOpenFileName(
            self.widget,
            "Choose a trusted IDB to read from a temporary copy",
            "",
            "IDA database (*.i64)",
        )
        if path:
            if os.path.samefile(path, self.key[0]):
                raise ValueError("Choose a different database.")
            self.read_idb(path)

    def read_idb(self, path):
        import queue
        import threading

        stop = self.stop = threading.Event()
        events = self.events = queue.SimpleQueue()

        def read():
            try:
                result = _import_idb_project(path, stop.is_set, events.put)
            except Exception as exc:
                result = exc
            events.put(result)

        self.render()
        threading.Thread(target=read, daemon=True).start()
        self.timer.start(80)

    def close(self, *_):
        self.closed = True
        self.cache.drop_hooks()
        self.abort()

    def abort(self):
        if self.job is not None:
            self.token.set()
            self.scanning = False
            self.read = None
            self.job = self.complete = self.token = None
            self.outcome = ""
            self.timer.stop()
            if not self.closed:
                self.resolving(False)
        if self.stop is not None:
            self.stop.set()
            self.stop = None
            self.timer.stop()

    def poll(self):
        try:
            if self.job is not None and not self.scanning:
                self.advance()
            elif self.stop is not None:
                self.drain_events()
        except Exception as exc:
            self.failed(exc)

    def failed(self, exc):
        outcome = self.outcome
        self.abort()
        if not self.closed:
            self.note.setText(outcome + str(exc))

    def drain_events(self):
        import queue

        if self.key != self.database():
            self.open()
            return
        while self.stop is not None:
            try:
                result = self.events.get_nowait()
            except queue.Empty:
                return
            if isinstance(result, str):
                self.note.setText(result)
                continue
            self.abort()
            self.render()
            if isinstance(result, Exception):
                self.note.setText(str(result))
            else:
                self.preview(result)

    def snapshot(self):
        _, build, arch = self.key
        return _SignatureProject(self.project.name, build, arch, self.project.entries)

    def persist(self):
        project = self.snapshot()
        _save_idb_project(project)
        self.set_project(project, True, resolved=True)

    def export_json(self):
        path, _ = self.host._qt[0].QFileDialog.getSaveFileName(
            self.widget, "Export portable project", "signatures.json", "JSON (*.json)"
        )
        if path:
            _save_json_project(path, self.snapshot())
            self.note.setText(f"Exported to {path}. IDB storage unchanged.")

    def switch_mode(self, function):
        # Keep the displayed mode and table together until the new scan succeeds.
        current = self.default_function
        (self.function_button if current else self.matched_button).setChecked(True)
        if current != function:
            self.start_review(function)

    def start_review(self, function=False):
        def publish(rows, items):
            self.rows = rows
            self.reviewing = True
            self.default_function = function
            (self.function_button if function else self.matched_button).setChecked(True)
            self.render(items)

        self.begin(self.project, publish, table=True, review=True, function=function)

    def permissions(self):
        C = self.host._qt[2]
        allow = self.override.isChecked()
        self.tree.blockSignals(True)
        for i in range(self.tree.topLevelItemCount()):
            row = self.rows[i]
            item = self.tree.topLevelItem(i)
            if not row.eligible(False):
                item.setCheckState(0, C.Qt.CheckState.Unchecked)
                item.setText(4, "Replace name" if row.eligible(allow) else row.reason)
            flag = C.Qt.ItemFlag.ItemIsUserCheckable
            if row.eligible(allow):
                item.setFlags(item.flags() | flag)
            else:
                item.setFlags(item.flags() & ~flag)
                item.setData(0, C.Qt.ItemDataRole.CheckStateRole, None)
            item.setToolTip(4, _plain_tooltip(item.text(4)))
        self.tree.blockSignals(False)
        self.count()

    def selected(self):
        return [
            i
            for i, row in enumerate(self.rows)
            if row.eligible(self.override.isChecked())
            and self.tree.topLevelItem(i).checkState(0)
            == self.host._qt[2].Qt.CheckState.Checked
        ]

    def count(self, *_):
        count = len(self.selected())
        self.apply.setText(f"Apply {count}")
        self.apply.setEnabled(bool(count))
        self.script.setEnabled(bool(count))

    def rename(self):
        args = self.project, self.rows, self.selected(), self.override.isChecked()
        default_function = self.default_function

        def apply(rows):
            result = _apply_project_renames(*args, verified_rows=rows)
            self.reviewing = False
            # The old table now contains stale names, even if refresh is cancelled.
            self.rows = []
            self.render()
            self.refresh(result)

        self.begin(self.project, apply, function=default_function)

    def export_script(self):
        args = self.project, self.rows, self.selected(), self.override.isChecked()
        default_function = self.default_function
        self.begin(
            self.project,
            lambda rows: self.show_script(args, rows, default_function),
            function=default_function,
        )

    def show_script(self, args, rows, default_function=None):
        if default_function is None:
            default_function = self.default_function
        W = self.host._qt[0]
        key = self.key
        text = _project_script(*args, verified_rows=rows)
        self.note.setText("Review the script before exporting.")
        dialog = W.QDialog(self.widget)
        dialog.setWindowTitle("IDAPython preview")
        layout = W.QVBoxLayout(dialog)
        code = W.QPlainTextEdit(text)
        code.setFont(self.host._mono)
        code.setReadOnly(True)
        layout.addWidget(code)
        layout.addWidget(self.host._button("Export script…", dialog.accept))
        dialog.resize(640, 420)
        if dialog.exec() and not self.closed:
            path, _ = W.QFileDialog.getSaveFileName(
                self.widget, "Export script", "rename.py", "Python (*.py)"
            )
            if path:
                if not path.lower().endswith(".py") or os.path.islink(path):
                    raise ValueError("Choose a Python script (.py) as the destination.")
                if self.closed or key != self.database() or self.rows is not args[1]:
                    raise ValueError(
                        "Project results changed. Resolve and review again."
                    )

                def write(verified):
                    if text != _project_script(*args, verified_rows=verified):
                        raise ValueError(
                            "Project results changed. Resolve and review again."
                        )
                    output = self.host._qt[2].QSaveFile(path)
                    data = text.encode("utf-8")
                    if (
                        not output.open(
                            self.host._qt[2].QIODevice.OpenModeFlag.WriteOnly
                        )
                        or output.write(data) != len(data)
                        or not output.commit()
                    ):
                        raise OSError(output.errorString())
                    self.note.setText(f"Exported to {path}.")

                self.begin(self.project, write, function=default_function)
