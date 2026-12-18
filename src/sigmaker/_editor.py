# pragma: exclude file
from __future__ import annotations

import dataclasses

import idaapi

from . import (
    Clipboard,
    GenerationStatus,
    Signature,
    SignatureByte,
    SignatureSearcher,
    UIServices,
    _FORMAT_LABELS,
    _SEARCH_DEBOUNCE_MS,
    _SEARCH_MIN_DEFINED_BYTES,
    _ignore_progress_message,
    _instruction_groups,
    _null_progress,
    _plain_tooltip,
)
from ._project_ui import _ThemeColors, _theme_colors


class _SignatureEditor:
    """Edit a private mask over the original bytes. Only Copy writes the clipboard."""

    _PAGE_SIZE = 512
    _PREVIEW_SIZE = 128

    def __init__(self, host):
        self._host = host
        W, G, C = host._qt
        self.widget = W.QWidget()
        layout = W.QVBoxLayout(self.widget)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)
        self._mono = G.QFont(host._mono)
        theme = getattr(host, "_theme", None)
        if not isinstance(theme, _ThemeColors):
            theme = _theme_colors(self.widget, host._qt)
        self._theme = theme
        dark = theme.dark
        self._good = "#74d7ae" if dark else "#126443"
        self._amber = "#ffc271" if dark else "#894600"
        self.groups = []
        self.cells = []
        self._timer = C.QTimer(self.widget)
        self._timer.setSingleShot(True)
        self._timer.setInterval(_SEARCH_DEBOUNCE_MS)
        self._timer.timeout.connect(self._check)
        # Wait for tab visibility, width and wrapped rows to settle before measuring.
        self._fit_timer = C.QTimer(self.widget)
        self._fit_timer.setSingleShot(True)
        self._fit_timer.timeout.connect(self._fit_window)

        def row():
            line = W.QHBoxLayout()
            layout.addLayout(line)
            return line

        def divider():
            rule = W.QFrame()
            rule.setFixedHeight(1)
            rule.setStyleSheet(f"background: {theme.mid};")
            layout.addWidget(rule)

        divider()
        self._top = top = row()
        self.status = W.QLabel()
        self.status.setWordWrap(True)
        self.info = W.QLabel()
        self.detail = W.QCheckBox("Show operands")
        self.detail.clicked.connect(self._expand)
        top.addWidget(self.status, 1)
        top.addWidget(self.info)
        top.addWidget(self.detail)

        editor = self

        class Scroll(W.QScrollArea):
            def resizeEvent(self, event):
                super().resizeEvent(event)
                if editor.groups and not editor.detail.isChecked():
                    editor._wrap()

        self._area = Scroll()
        self._area.setWidgetResizable(True)
        self._area.setStyleSheet(
            f"QScrollArea {{background: {theme.base}; border: 1px solid {theme.mid};"
            " border-radius: 5px; padding: 2px;}"
        )
        self._area.setMinimumHeight(48)
        layout.addWidget(self._area, 1)
        self._pager = W.QWidget()
        pager = W.QHBoxLayout(self._pager)
        pager.setContentsMargins(0, 0, 0, 0)
        self.previous = self._button("Previous", self._previous_page)
        self.next = self._button("Next", self._next_page)
        self._page_label = W.QLabel()
        pager.addWidget(self._page_label, 1)
        pager.addWidget(self.previous)
        pager.addWidget(self.next)
        layout.addWidget(self._pager)
        tools = row()
        self.hint = W.QLabel()
        self.hint.setTextFormat(C.Qt.TextFormat.PlainText)
        self.hint.setSizePolicy(
            W.QSizePolicy.Policy.Ignored, W.QSizePolicy.Policy.Preferred
        )
        tools.addWidget(self.hint, 1)
        self.undo = self._button("Undo", self._undo)
        self.reset = self._button("Reset", lambda: self._edit(self._initial))
        tools.addWidget(self.undo)
        tools.addWidget(self.reset)
        choices = row()
        choices.setSpacing(0)
        self.formats = {}
        self._buttons = W.QButtonGroup(self.widget)
        for fmt, label in _FORMAT_LABELS.items():
            button = self._button(label, lambda fmt=fmt: self._format(fmt))
            button.setCheckable(True)
            index = len(self.formats)
            side = "left" if index == 0 else "right" if index == len(_FORMAT_LABELS) - 1 else None
            corners = (
                f"border-top-{side}-radius: 4px; border-bottom-{side}-radius: 4px;"
                if side else ""
            )
            button.setStyleSheet(
                f"QPushButton {{padding: 4px 10px; background: {theme.button}; color: {theme.button_text};"
                f" border: 1px solid {theme.mid};"
                + ("border-left: none;" if index else "") + corners + "}"
                f"QPushButton:checked {{background: {theme.highlight}; color: {theme.highlighted_text};}}"
                f"QPushButton:hover, QPushButton:focus {{border-color: {theme.highlight}; text-decoration: underline;}}"
            )
            self._buttons.addButton(button)
            choices.addWidget(button)
            self.formats[fmt] = button
        choices.addStretch()

        class Output(W.QPlainTextEdit):
            def keyPressEvent(self, event):
                # The text widget can claim Copy before the editor shortcut.
                if editor._preview and event.matches(G.QKeySequence.StandardKey.Copy):
                    editor._copy()
                    return
                super().keyPressEvent(event)

        self.output = Output()
        self.output.setReadOnly(True)
        self.output.setStyleSheet(
            f"QPlainTextEdit {{border: 1px solid {theme.mid}; border-radius: 2px;}}"
        )
        self.output.setFont(self._mono)
        self._max_height = self.output.maximumHeight()
        layout.addWidget(self.output)
        divider()
        self._actions = actions = row()
        key = G.QKeySequence(G.QKeySequence.StandardKey.Copy)
        native = key.toString(G.QKeySequence.SequenceFormat.NativeText)
        self._copy_hint = f"{native}   Copy signature"
        self.feedback = W.QLabel()
        actions.addWidget(self.feedback, 1)
        self.find = self._button("Find matches", self._find)
        self.copy = self._button("Copy", self._copy)
        self.copy.setStyleSheet(
            "QPushButton {padding: 5px 12px; border-radius: 4px; font-weight: bold; "
            f"background: {theme.highlight}; color: {theme.highlighted_text};}}"
            f"QPushButton:disabled {{background: {theme.mid}; color: {theme.text};}}"
            f"QPushButton:focus, QPushButton:hover {{border: 1px solid {theme.text};}}"
        )
        self.add = self._button("Add to project…", host._project_page.add_signature)
        actions.addWidget(self.add)
        self.export = self._button("Export…", self._export)
        actions.addWidget(self.export)
        actions.addWidget(self.find)
        actions.addWidget(self.copy)
        shortcut = getattr(G, "QShortcut", None) or W.QShortcut
        for key, action in ((key, self._copy), (G.QKeySequence("Ctrl+Z"), self._undo)):
            binding = shortcut(key, self.widget)
            binding.setContext(C.Qt.ShortcutContext.WidgetWithChildrenShortcut)
            binding.activated.connect(action)

    def _button(self, label, action):
        button = self._host._qt[0].QPushButton(label)
        button.setAutoDefault(False)
        button.clicked.connect(lambda _=False: action())
        return button

    def stop(self):
        if self._timer.isActive():
            self._timer.stop()
            self._status("Edited · unchecked")

    def text(self):
        return format(self._signature, self._fmt.value) if self._preview else self._text

    def edits(self):
        return self._mask, self._trail, self._fmt

    def load(self, result, settings, *, edits=None, verify_range=False):
        self.stop()
        self._address = int(result.address) if result.address is not None else None
        self._scope = self._address if settings.scope_to_segment else None
        self._count = result.match_count
        self._partial = result.status == GenerationStatus.PARTIAL_ON_CANCEL
        unchecked_range = getattr(self._host, "_unchecked_range", False)
        self._unchecked = self._address is None or unchecked_range
        self._preview = (
            unchecked_range
            and not verify_range
            and len(result.signature) > self._PAGE_SIZE
        )
        for control in (self._area, self.detail, self.hint, self.undo, self.reset):
            control.setVisible(not self._preview)
        self._pager.setVisible(
            not self._preview and len(result.signature) > self._PAGE_SIZE
        )
        self.export.setVisible(self._preview)
        if self._preview and self._top.indexOf(self.find) < 0:
            self._top.addWidget(self.find)
        elif not self._preview and self._actions.indexOf(self.find) < 0:
            self._actions.insertWidget(self._actions.indexOf(self.copy), self.find)
        self.find.setText("Check uniqueness" if self._preview else "Find matches")
        rows = 2 if len(result.signature) <= 32 else 3
        if self._preview:
            rows = self._PREVIEW_SIZE // 16
        metrics = self.output.fontMetrics()
        # QPlainTextEdit lays out each preview block separately. Qt 5 can
        # round each line up even when the font's line spacing rounds down.
        line = max(metrics.lineSpacing(), metrics.height() + 1) if self._preview else metrics.lineSpacing()
        height = line * rows + 14
        self.output.setMaximumHeight(self._max_height if self._preview else height)
        self.output.setMinimumHeight(height)
        if self._preview:
            self.groups = []
            self.cells = []
            self._blocks = []
            panel = self._area.takeWidget()
            if panel is not None:
                panel.deleteLater()
            self._trail = []
            self._signature = Signature(result.signature)
            size = len(self._signature)
            count = sum(b.is_wildcard for b in self._signature)
            self.info.setText(
                f"{size:,} bytes  ·  {count:,} wildcard" + ("s" if count != 1 else "")
            )
            self._status("Unchecked selection" if count < size else "Keep a fixed byte")
            for button in (self.add, self.find, self.copy, self.export):
                button.setEnabled(count < size)
            self._format(settings.preferred_format)
            return
        self.feedback.setText(self._copy_hint)
        self._raw = bytes(b.value for b in result.signature)
        self._initial = frozenset(
            i for i, b in enumerate(result.signature) if b.is_wildcard
        )
        self._verify_range = verify_range
        self._mask, self._trail, self._fmt = edits or (
            self._initial, [], settings.preferred_format
        )
        self._anchor = None
        self.detail.setChecked(getattr(settings, "show_operands", False))
        self._pages = [0]
        self._show_page()
        self._render()

    def _next_page(self):
        self._pages.append(self._page_end)
        self._show_page()

    def _previous_page(self):
        self._pages.pop()
        self._show_page()

    def _show_page(self):
        # Decode one extra instruction so a page boundary does not turn a
        # complete instruction into a raw tail. Decoder offsets are page-local.
        start = self._pages[-1]
        address = self._address + start if self._address is not None else None
        length = min(len(self._raw) - start, self._PAGE_SIZE + 16)
        self.groups = []
        for group in _instruction_groups(address, length):
            if group.offset + group.size > self._PAGE_SIZE:
                break
            self.groups.append(group)
        if not self.groups and length:
            # An unusually large decoded item must still allow forward progress.
            self.groups = _instruction_groups(None, min(length, self._PAGE_SIZE))
        self._page_end = start + sum(group.size for group in self.groups)
        self._page_label.setText(
            f"Bytes {start + 1}–{self._page_end} of {len(self._raw)}"
        )
        self.previous.setEnabled(start > 0)
        self.next.setEnabled(self._page_end < len(self._raw))
        self._build()
        self._paint()
        self._area.verticalScrollBar().setValue(0)
        self._area.horizontalScrollBar().setValue(0)

    def _expand(self, checked):
        self._host._remember_operands(checked)
        self._build()
        self._paint()
        self.fit()

    def fit(self):
        self._fit_timer.start(0)

    def _fit_window(self):
        """Fit the visible controls and instruction rows independently of the last tab."""
        window = self.widget.window()
        if not self.groups or not self.widget.isVisible() or not window.layout():
            return
        window.layout().activate()
        height = self._grid.minimumSize().height() + 2 * self._area.frameWidth() + 2
        if self._grid.minimumSize().width() > self._area.width() - 2 * self._area.frameWidth():
            height += self._area.horizontalScrollBar().sizeHint().height()
        # Limit automatic growth only. Manual resizing can use the whole viewport.
        extra = max(0, min(height, 240) - self._area.minimumHeight())
        window.resize(window.width(), window.minimumSizeHint().height() + extra)

    def _build(self):
        W, G, C = self._host._qt
        editor = self
        detailed = self.detail.isChecked()
        self.cells = []
        self._blocks = []
        class Panel(W.QWidget):
            def paintEvent(self, event):
                super().paintEvent(event)
                grid = self.layout()
                margins = grid.contentsMargins()
                painter = G.QPainter(self)
                pen = G.QPen(editor._theme.mid_color)
                pen.setStyle(C.Qt.PenStyle.DotLine)
                painter.setPen(pen)
                # Draw between actual rows so compact reflow never leaves stale rules.
                for row in range(1, grid.rowCount()):
                    current = grid.cellRect(row, 0)
                    if current.isEmpty():
                        continue
                    y = (grid.cellRect(row - 1, 0).bottom() + current.top()) // 2
                    painter.drawLine(margins.left(), y, self.width() - margins.right(), y)
                painter.end()

        panel = Panel()
        panel.setBackgroundRole(G.QPalette.ColorRole.Base)
        theme = self._theme
        panel.setStyleSheet(
            f"""
            QWidget {{ background: {theme.base}; color: {theme.text}; }}
            QLabel {{background: transparent; color: {theme.text};}}
            QPushButton#byte {{ border: 1px solid {theme.mid}; border-radius: 4px;
                               color: {theme.button_text}; background: {theme.button}; padding: 0; }}
            QPushButton#byte:checked {{ background: {theme.base}; color: {theme.text};
                                       border: 1px dashed {theme.highlight}; font-weight: bold; }}
            QPushButton#byte:hover, QPushButton#byte:focus, QPushButton#byte[span="true"] {{
                border: 2px solid {theme.highlight}; }}
            QPushButton#mnemonic {{ border: none; color: {theme.link}; font-weight: bold; padding: 0; }}
            QPushButton#mnemonic:hover, QPushButton#mnemonic:focus {{ text-decoration: underline; }}
            """
        )
        self._grid = grid = W.QGridLayout(panel)
        grid.setContentsMargins(5, 2, 5, 2)
        grid.setVerticalSpacing(8)
        grid.setHorizontalSpacing(12)
        grid.setAlignment(C.Qt.AlignmentFlag.AlignTop)

        class Offset(W.QLabel):
            def mouseDoubleClickEvent(self, event):
                if editor._address is not None:
                    idaapi.jumpto(editor._address + self.offset)
                super().mouseDoubleClickEvent(event)

        class Operand(W.QLabel):
            def mark(self, on):
                for cell in self.targets:
                    cell.setProperty("span", on)
                    cell.style().unpolish(cell)
                    cell.style().polish(cell)
                    cell.update()

            def enterEvent(self, event):
                self.mark(True)
                super().enterEvent(event)

            def leaveEvent(self, event):
                self.mark(False)
                super().leaveEvent(event)

        class Byte(W.QPushButton):
            def enterEvent(self, event):
                editor.hint.setText(self.hover_text)
                super().enterEvent(event)

            def leaveEvent(self, event):
                editor._hint()
                super().leaveEvent(event)

        self._hint()
        for row, group in enumerate(self.groups):
            offset = self._pages[-1] + group.offset
            indices = range(offset, offset + group.size)
            title = self._button(group.mnemonic, lambda r=indices: self._toggle(r))
            title.setObjectName("mnemonic")
            title.setToolTip("Toggle the whole instruction")
            title.setFont(self._host._mono)
            off = Offset(f"+{offset:02X}")
            off.offset = offset
            off.setFont(self._host._mono)
            if self._address is not None:
                off.setToolTip(f"Double-click to jump to {self._address + offset:#x}")
            line = W.QHBoxLayout()
            line.setSpacing(3)
            for i in indices:
                cell = Byte()
                cell.setAutoDefault(False)
                cell.setCheckable(True)
                cell.setObjectName("byte")
                cell.setFont(self._mono)
                cell.hover_text = (
                    f"+{i:02X}   {self._raw[i]:02X}   ·   {group.mnemonic} {', '.join(group.operands)}"
                )
                cell.setToolTip(_plain_tooltip(cell.hover_text))
                cell.clicked.connect(lambda _=False, i=i: self._click(i))
                width = max(28, cell.fontMetrics().horizontalAdvance("00") + 12)
                height = max(26 if detailed else 28, cell.fontMetrics().height() + 6)
                cell.setFixedSize(width, height)
                line.addWidget(cell)
                self.cells.append(cell)
            if detailed:
                line.addStretch()
                grid.addWidget(off, row, 0)
                grid.addLayout(line, row, 1)
                grid.addWidget(title, row, 2)
                operands = W.QHBoxLayout()
                for j, text in enumerate(group.operands):
                    item = Operand()
                    item.setTextFormat(C.Qt.TextFormat.PlainText)
                    item.setText(text + ("," if j + 1 < len(group.operands) else ""))
                    item.setFont(self._host._mono)
                    span = group.spans[j] if j < len(group.spans) else ()
                    item.targets = [self.cells[i] for i in span]
                    operands.addWidget(item)
                operands.addStretch()
                grid.addLayout(operands, row, 3)
                grid.setColumnStretch(3, 1)
            else:
                block = W.QWidget(panel)
                column = W.QVBoxLayout(block)
                column.setContentsMargins(0, 0, 0, 0)
                column.setSpacing(3)
                heading = W.QHBoxLayout()
                heading.setSpacing(9)
                heading.addWidget(title)
                heading.addWidget(off)
                heading.addStretch()
                column.addLayout(heading)
                column.addLayout(line)
                block.setFixedWidth(block.minimumSizeHint().width())
                self._blocks.append(block)
        if not detailed:
            self._wrap()
        self._area.setWidget(panel)

    def _wrap(self):
        # Each row owns its own horizontal layout so instructions can vary in width.
        while self._grid.count():
            self._grid.takeAt(0)
        width = self._area.width() - self._area.verticalScrollBar().sizeHint().width()
        margins = self._grid.contentsMargins()
        width -= margins.left() + margins.right() + 2 * self._area.frameWidth()
        used = 0
        for block in self._blocks:
            size = block.minimumSizeHint().width()
            if not used or used + size > width:
                line = self._host._qt[0].QHBoxLayout()
                line.setSpacing(12)
                self._grid.addLayout(line, self._grid.count(), 0)
                line.addStretch()
                used = 0
            line.insertWidget(line.count() - 1, block)
            used += size + line.spacing()
        self._grid.invalidate()

    def _hint(self):
        self.hint.setText("Click a byte to toggle it. Shift-click for a range.")

    def _click(self, index):
        W, _, C = self._host._qt
        first = index
        if (
            self._anchor is not None
            and W.QApplication.keyboardModifiers() & C.Qt.KeyboardModifier.ShiftModifier
        ):
            first = self._anchor
        self._anchor = index
        self._toggle(range(min(first, index), max(first, index) + 1))

    def _toggle(self, indices):
        selected = frozenset(indices)
        self._edit(
            self._mask - selected if selected <= self._mask else self._mask | selected
        )

    def _edit(self, mask):
        self._trail.append(self._mask)
        self._mask = mask
        self._render()

    def _undo(self):
        if self._trail:
            self._mask = self._trail.pop()
            self._anchor = None
            self._render()

    def _paint(self):
        for i, cell in enumerate(self.cells, self._pages[-1]):
            wildcard = i in self._mask
            cell.setChecked(wildcard)
            cell.setText("?" if wildcard else f"{self._raw[i]:02X}")
            cell.setAccessibleName(
                f"Byte {i + 1}, {self._raw[i]:02X}" + (", wildcard" if wildcard else "")
            )

    def _format(self, fmt):
        self._fmt = fmt
        self.formats[fmt].setChecked(True)
        if self._preview:
            prefix = Signature(self._signature[: self._PREVIEW_SIZE])
            text = format(prefix, fmt.value)
            if fmt.value == "ida":
                tokens = text.split()
                text = "\n".join(
                    " ".join(t.rjust(2) for t in tokens[i : i + 16])
                    for i in range(0, len(tokens), 16)
                )
            self.output.setPlainText(text)
            self.feedback.setText(
                f"Previewing first {len(prefix)} of {len(self._signature):,} bytes"
            )
            self.export.setText("Export…")
            self.copy.setText("Copy all")
            return
        self._text = format(self._signature, fmt.value)
        preview = self._text if len(self._text) <= 8192 else self._text[:8192] + "…"
        self.output.setPlainText(preview)
        self.copy.setText("Copy " + _FORMAT_LABELS[fmt])

    def _render(self):
        self.stop()
        self._paint()
        self._signature = Signature(
            SignatureByte(v, i in self._mask) for i, v in enumerate(self._raw)
        )
        self._format(self._fmt)
        fixed = len(self._raw) - len(self._mask)
        n = len(self._mask)
        self.info.setText(
            f"{len(self._raw)} bytes  ·  {n} wildcard" + ("s" if n != 1 else "")
        )
        self.undo.setEnabled(bool(self._trail))
        self.reset.setEnabled(self._mask != self._initial)
        self.add.setEnabled(bool(fixed))
        self.copy.setEnabled(bool(fixed))
        self.find.setEnabled(bool(fixed))
        if not fixed:
            self._status("Keep a fixed byte")
        elif self._mask == self._initial and not self._verify_range:
            if self._partial:
                count = self._count
                self._status(
                    "Not unique"
                    if count is None
                    else f"{count} matches" + self._suffix()
                )
            elif self._unchecked:
                self._status("Unchecked selection")
            else:
                self._status("Unique" + self._suffix())
        elif (
            len(self._raw) > self._PAGE_SIZE
            or not self._host._auto_search_ok
            or fixed < _SEARCH_MIN_DEFINED_BYTES
        ):
            self._status("Use Find matches to check")
        else:
            self._status("Checking…")
            self._timer.start()

    def _suffix(self):
        return " in segment" if self._scope is not None else " in database"

    def _status(self, text):
        color = (
            self._good
            if text.startswith("Unique") and not self._partial
            else self._amber
        )
        self.status.setStyleSheet(f"color: {color}; font-weight: bold;")
        self.status.setText(("Partial · " if self._partial else "") + text)

    def _check(self):
        try:
            scope = SignatureSearcher._scope_for_ea(self._scope)
            if self._scope is not None and scope is None:
                self._status("Segment unavailable")
                return
            # Live checks cannot open a progress box on every edit.
            quiet = dataclasses.replace(
                UIServices.current(),
                progress=_null_progress,
                replace_progress_message=_ignore_progress_message,
            )
            with UIServices.use(quiet):
                hits = SignatureSearcher.find_all(
                    format(self._signature, "ida"),
                    scope=scope,
                    skip_more_than_one=True,
                    raise_on_cancel=True,
                )
        except Exception:
            self._status("Check unavailable")
            return
        if not hits:
            message = "0 matches"
        elif len(hits) > 1:
            message = "2+ matches"
        else:
            message = "Unique" if int(hits[0]) == self._address else "1 match elsewhere"
        self._status(message + self._suffix())

    def _find(self):
        self.stop()
        self._host._find_edited(format(self._signature, "ida"), self._scope)

    def _export(self):
        W, _, C = self._host._qt
        path, _ = W.QFileDialog.getSaveFileName(
            self.widget, "Export entire pattern", "selection.txt"
        )
        if not path:
            return
        output = C.QSaveFile(path)
        data = self.text().encode("utf-8")
        if (
            not output.open(C.QIODevice.OpenModeFlag.WriteOnly)
            or output.write(data) != len(data)
            or not output.commit()
        ):
            W.QMessageBox.warning(self.widget, "Export failed", output.errorString())
            return
        self.export.setText("Exported")

    def _copy(self):
        if self.copy.isEnabled():
            success = "Copied all" if self._preview else "Copied"
            self.copy.setText(
                success if Clipboard.set_text(self.text()) else "Copy failed"
            )
