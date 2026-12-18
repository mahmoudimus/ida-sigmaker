# SigMaker UI style guide

Design for someone switching between the disassembly and SigMaker many times
a day. Keep the active address, the result and the next action visible together.
When a new control costs a row of results, first try putting it beside the
action it affects.

Use [Usage](../README.md#usage) for the user workflow. This guide covers
layout decisions and how to check them when changing Qt widgets.

## Window and controls

- Keep **Create**, **Search** and **Project** left-aligned inside one frame.
  Place **About** and **Settings** at the top right, clear of the pane border.
  On macOS, scope Fusion to the tab widget, tab bar and corner buttons. Leave
  IDA's application style and palette alone.
- Use the host UI font for controls. For bytes, addresses and symbols, use
  [`_code_font`](../src/sigmaker/_window.py) to follow the disassembly font,
  including size and weight. Its fallback order is JetBrains Mono, Cascadia
  Mono, IBM Plex Mono, Menlo, Consolas, then system monospace.
- Use palette roles for surfaces, borders, text and selection. Pair color
  with a label, shape or check state. Check focus, hover, disabled and
  selected states in both light and dark themes.
- Keep the current action explicit. Clicking the Generate label runs it.
  Clicking the chevron opens the menu. Center the small arrow inside a
  separate 24 px target within the same border. Test the longest label.
- Preserve **Ctrl-Alt-S** to open SigMaker and **Ctrl-Alt-F** to search.
  Leave generation at the cursor user-configurable. Opening a window or
  switching tabs should never change the clipboard.

## Signature editor

![Linux Create tab showing dotted instruction boundaries, dashed wildcards and a connected format selector](../assets/ux/guide-editor-linux.png)

Use a thin solid border around the editable byte area, faint dotted lines
between displayed rows, and dashed outlines with a question mark for wildcard
bytes. Keep the output field separate. Use one connected format selector
with **IDA**, **x64Dbg**, **C (mask)** and **C (bitmask)**. The Copy button
names the selected format.

Start compact and remember **Show operands**. Wrap between instructions.
Keep byte clicks, range selection, mnemonic toggles and keyboard undo usable
in both layouts. Keep scope and uniqueness visible. Clear stale feedback
when the pattern changes.

Fit the visible rows after the layout settles. Hidden tabs must not determine
the opening height. Limit automatic growth of the byte area to 240 px and
let manual resizing reveal more. A page-sized selection should use a bounded
preview while Copy and Export retain the complete pattern.

## Tables and rename review

![Windows Project tab with all five columns visible and no horizontal scrollbar](../assets/ux/guide-project-windows.png)

Use the shared `_style_tree` helper for uniform rows and alternating backgrounds.
Keep **Decision** visible. Give address and status columns room for their
contents, then share the remaining width between the name columns. Elide
long names visually and show the complete original text in a tooltip. Render
symbols literally, including angle brackets in C++ templates.

Reserve the native vertical scrollbar width once, even before rows appear.
A 16 px allowance on a system with a 17 px scrollbar caused one pixel of
overflow and cost a whole row. Leave horizontal scrolling available when
users widen a column or the window becomes too narrow.

![macOS dark theme showing Match and Rename at separately, with details below the selected row](../assets/ux/guide-review-macos.png)

In review, separate **Match** from **Rename at**. Explain the effect of the
selected row below the table and let longer explanations wrap. Changing the
destination clears prior approvals. Keep existing-name replacement explicit.
Previewing a project must never apply a rename.

## Spacing reference

Use Qt logical pixels. These values describe the current layout. Allow room
for larger fonts, checkboxes and native controls.

| Element | Reference |
| --- | --- |
| Outer window inset | 10 px |
| Create and Search page inset | 9 px, giving 21 px to the content edge with the frame |
| Project and review page inset | 8 px, giving 20 px to the content edge |
| Editor, Search and Project vertical spacing | 4 px |
| Tree cell padding | 1 px vertically, 4 px horizontally |
| Review detail card | 8 px sides, 3 px top and bottom, 2 px between lines |

## Check a change

1. Test the affected interaction in [the window](../tests/unit_test_qt.py),
   [editor](../tests/unit_test_editor.py) or [Project](../tests/unit_test_project_qt.py)
   suite. Check geometry after Qt has laid out the widgets. Assert that labels
   fit and intended actions fire. Avoid exact screenshot comparisons in CI.
2. Run the [offscreen tests](../.github/workflows/python.yml) separately for
   PyQt5 and PySide6. Keep Qt optional for headless callers. Check the
   [embedder contract](../README.md#stability-contract) and test the
   [assembled plugin](../.github/workflows/standalone.yml) as well as the
   source checkout. Open the checkout through IDA's registered action to
   exercise the real loader.
3. For layout changes, capture the same populated views on Windows, Linux
   and macOS. Record IDA and Qt versions, font, theme and whether the capture
   is offscreen. Compare at equal logical widths with the top left corners
   aligned. Divide Retina pixel dimensions by the device pixel ratio.
4. Try a narrow window, a large listing font, long names and a wide scrollbar.
   Check an empty project, then a populated one. Switch back to a short
   signature and check that Create shrinks again. For slow operations, check
   cancellation and make sure stale results cannot enable Apply.

### Density baseline

The [reference build](https://github.com/mahmoudimus/ida-sigmaker/commit/a276572)
used IDA 9.4 at **790 × 450**, a search for `48 83 EC ?` with 22 matches
and a project with 36 entries. Linux ran offscreen. Each cell gives full
rows visible and the height of one row in logical pixels.

| View | Windows | Linux | macOS |
| --- | --- | --- | --- |
| Search | 17 × 15 px | 15 × 18 px | 14 × 18 px |
| Project | 10 × 18 px | 11 × 18 px | 10 × 20 px |
| Rename review | 8 × 18 px | 9 × 18 px | 8 × 20 px |

Compare each platform against its own baseline. If a row disappears, check
the viewport height, header, scrollbars and surrounding margins before
changing typography. In the reference macOS review, recovering just 3 px
made the eighth row fully visible without changing the font.
