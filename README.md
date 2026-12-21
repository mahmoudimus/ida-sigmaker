# SigMaker for IDA Pro 9.0+

<img src="https://github.com/mahmoudimus/ida-sigmaker/blob/main/assets/sigmaker-logo.png?raw=true" width="104px" height="100px" alt="Magnifying glass with the word 'sigmaker' and a cross-hair over the 'A' in sigmaker" /> [![ida-sigmaker tests](https://github.com/mahmoudimus/ida-sigmaker/actions/workflows/python.yml/badge.svg)](https://github.com/mahmoudimus/ida-sigmaker/actions/workflows/python.yml) [![coverage](https://codecov.io/gh/mahmoudimus/ida-sigmaker/branch/main/graph/badge.svg)](https://codecov.io/gh/mahmoudimus/ida-sigmaker)

SigMaker turns instructions or selected bytes into a signature you can search
for in another build. Edit wildcards in **Create**, check matches in **Search**
and use **Project** to review names before applying them to a new database.
The standalone plugin runs on Windows, macOS and Linux with IDAPython and
no third-party dependencies.

> [!NOTE]
> **SigMaker 2.0.0-rc.3** is a major release candidate. New since 1.17.2 ([`v1.17.2...v2.0.0-rc.3`](https://github.com/mahmoudimus/ida-sigmaker/compare/v1.17.2...v2.0.0-rc.3)):
>
> - **Unified Create, Search and Project window** — replaces the old modal launcher with one floating Qt window; opening or switching tabs leaves the clipboard untouched, and **Ctrl-Alt-F** opens Search directly
> - **Interactive instruction-grouped editor** — groups bytes by instruction, toggles wildcards by byte, range or instruction with **Ctrl+Z** undo and **Reset**, shows optional disassembly operands, and performs live uniqueness checks
> - **Cross-build signature projects** — save named signatures in the IDB or JSON, import from another closed, trusted `.i64` via optional IDALib, resolve in a cancellable background worker with cached segment reads, and review matches before applying renames or exporting a standalone IDAPython script
> - **Expanded selection and function modes** — shortest unique in selection, unique from selection start, bounded 128-byte previews for selections over 512 bytes, **From function entry**, and per-chunk **Entire function** signatures
> - **Theme-aware Qt dialogs and SIMD visibility** — **Settings…** and the compact two-column **Wildcardable Operands** dialog are now Qt dialogs; **Settings…** and **About…** (plus their button tooltips) display whether SIMD speedups are enabled, disabled (with diagnostic tooltip), or unavailable
> - **QSS dark-theme support and cancellable xref loading** — dark CSS themes that leave Qt's underlying palette light (such as `dp701` and older IDA themes on Windows) render cleanly without modifying IDA's palette, and **From cross-references** copies searchable segments in cancellable 4 MiB chunks with immediate MiB progress
>
> **Compatibility:** Public Python generation, search and formatting APIs, all four output formats, and the standalone `class Profiler:` embedder boundary remain compatible with **1.17.2**. Headless search still defaults to silent progress.
>
> **Breaking changes:** **Ctrl-Alt-S** (`pysigmaker:show`) now opens or focuses the floating window instead of a modal form (assign a shortcut to `pysigmaker:create_cursor` for one-step generation and copy), and manual installs must use the assembled `sigmaker.py` from releases or `tools/build_standalone.py` rather than copying `src/sigmaker/__init__.py` alone. See [Upgrading from 1.x](docs/migration-v2.md) and [CHANGELOG.md](CHANGELOG.md).
>
> **Staying on 1.17.2:** we recommend **2.0.0-rc.3** — the interactive editor, dedicated Search tab, cross-build Projects, theme-aware Qt dialogs, and immediate xref progress make day-to-day signature work much smoother while keeping the core engine and API compatible. If you still want the old modal launcher or need to pin 1.x, grab `sigmaker.py` from the [v1.17.2 release](https://github.com/mahmoudimus/ida-sigmaker/releases/tag/v1.17.2) (and `pip install "sigmaker==1.17.2"` in IDA's Python environment for the matching optional SIMD wheel; HCLI also continues to serve 1.x until 2.0.0 leaves prerelease). See [Roll back](docs/migration-v2.md#roll-back) for switching back after trying 2.0.0-rc.3.
>
> **SigMaker 2.0.0-rc.3** runs on **IDA Pro 9.0–10.0** (Windows, macOS, and Linux).

[Download v2.0.0-rc.3](https://github.com/mahmoudimus/ida-sigmaker/releases/tag/v2.0.0-rc.3) ·
[Quickstart](#quickstart) ·
[Upgrading from 1.x](docs/migration-v2.md) ·
[Changelog](CHANGELOG.md)

![Create showing instruction operands and the editable signature](assets/ux/create.png)

## Quickstart

Try the [v2.0.0-rc.3 prerelease](https://github.com/mahmoudimus/ida-sigmaker/releases/tag/v2.0.0-rc.3)
using the standalone plugin. Stable downloads and HCLI installs still target the
latest non-prerelease release.

1. Download `sigmaker.py` from the
   [v2.0.0-rc.3 release](https://github.com/mahmoudimus/ida-sigmaker/releases/tag/v2.0.0-rc.3)
   (or [build it locally](#build-from-source)).
2. Close IDA. If HCLI manages your plugin, use a separate IDA user directory
   for testing. Otherwise, move any existing manual copy out of the
   [plugins directory](#need-to-find-your-plugin-directory). Copy the new
   `sigmaker.py` into the plugins directory and restart IDA.
3. Open a copy of your database. Place the cursor on an instruction with no selection and
   press **Ctrl-Alt-S**. Open **About…** or **Settings…** (or hover over either button)
   to verify **2.0.0-rc.3** and SIMD status.
4. In **Create**, click **Generate at cursor**. Click a byte to toggle a
   wildcard, then choose **Find matches**. Double-click a result to jump to it.
   Return to **Create** and click **Copy** to copy the edited pattern.

![The default compact editor groups bytes by instruction](assets/ux/compact.png)

Turn on **Show operands** for the expanded view at the top of this page.
SigMaker remembers your choice.

## Compatibility with 1.x

The [public Python API](#stability-contract), default signature generation
and four output formats remain compatible. The interactive workflow changed.

- **Ctrl-Alt-S** still launches SigMaker. The old dialog is now a floating
  window. Opening or focusing it leaves the clipboard unchanged. Macros
  that confirmed the old dialog after `pysigmaker:show` need updating.
- For one-step generation and copying, right-click in disassembly and choose
  **SigMaker → Signature at cursor**. Assign a shortcut to
  `pysigmaker:create_cursor` in IDA if you want one.
- **Ctrl-Alt-F** is new. It focuses **Search** when the window is open and
  opens a compact search dialog when the window is closed.

If you embed SigMaker, keep using the [standalone file or Python package](#gui-and-headless-embedding).
The generated file preserves the `class Profiler:` boundary for hosts that
extract the engine. See the [migration guide](docs/migration-v2.md) for
action IDs, settings and rollback.

## Table of contents

- [Quickstart](#quickstart)
- [Compatibility with 1.x](#compatibility-with-1x)
- [Installation](#installation)
  - [Quick Install](#quick-install)
  - [Build from source](#build-from-source)
  - [Install with hcli](#install-with-hcli)
  - [Need to find your plugin directory?](#need-to-find-your-plugin-directory)
  - [Where and what is my default user directory?](#where-and-what-is-my-default-user-directory)
- [SIMD Speedups](#simd-speedups)
- [Requirements](#requirements)
  - [Processor support](#processor-support)
- [What is a "sigmaker"?](#what-is-a-sigmaker)
- [Usage](#usage)
  - [Finding XREFs](#finding-xrefs)
  - [Signature searching](#signature-searching)
  - [Carry names across builds with Project](#carry-names-across-builds-with-project)
  - [Signature Configuration](#signature-configuration)
- [Performance](#performance)
  - [Benchmarks](#benchmarks)
  - [How it works](#how-it-works)
- [Using SigMaker as a library](#using-sigmaker-as-a-library)
  - [Batch search API](#batch-search-api)
  - [Custom batch search formatters](#custom-batch-search-formatters)
  - [Stability contract](#stability-contract)
  - [Used by](#used-by)
- [Acknowledgements](#acknowledgements)
- [Development & Releases](#development--releases)
  - [Coverage](#coverage)
  - [Contributing](#contributing)
- [Contact](#contact)

## Installation

For the release candidate, follow the [quickstart](#quickstart).
Quick Install and HCLI below cover stable releases.

### Quick Install

1. Download [`sigmaker.py`](https://github.com/mahmoudimus/ida-sigmaker/releases/latest/download/sigmaker.py) from the latest release.
2. Copy it to your IDA Pro plugins directory.
3. Optionally, run `pip install sigmaker` in IDA’s Python environment for SIMD speedups.
4. Restart IDA Pro.

### Build from source

Check out the revision you want to test. For PR #106, use the
[`diff/sigmaker-ux` branch](https://github.com/mahmoudimus/ida-sigmaker/tree/diff/sigmaker-ux).
Run this command from the repository root with Python 3.10 or newer.

```bash
python tools/build_standalone.py
```

Copy the resulting `dist/sigmaker.py` to your IDA Pro plugins directory and
restart IDA. To choose another output path, pass it as an argument, for example
`python tools/build_standalone.py build/sigmaker.py`. The builder uses only the
standard library. Copying `src/sigmaker/__init__.py` alone leaves out the UI modules.

### Install with hcli

[`hcli`](https://hcli.docs.hex-rays.com/) is Hex-Rays' command-line tool, and it can install sigmaker from the IDA Plugin Repository. Install `hcli` once:

```bash
curl -LsSf https://hcli.docs.hex-rays.com/install | sh        # macOS/Linux
iwr -useb https://hcli.docs.hex-rays.com/install.ps1 | iex    # Windows (PowerShell)
```

Then authenticate (see the [hcli docs](https://hcli.docs.hex-rays.com/)) and install the plugin:

```bash
hcli plugin search sigmaker
hcli plugin install SigMaker
```

`hcli` installs the plugin under `$IDAUSR/plugins/SigMaker` and installs the
matching `sigmaker` wheel into IDA's Python environment. That wheel includes
the SIMD speedups for supported Python and platform combinations, so an HCLI
install does not require a separate `pip install`. IDA loads the plugin on its
next launch. Requires IDA 9.0+.

### Need to find your plugin directory?

From IDA's Python console run the following command to find its plugin directory:

```python
import idaapi, os; print(os.path.join(idaapi.get_user_idadir(), "plugins"))
```

### Where and what is my default user directory?

The user directory is a location where IDA stores some of the global settings and which can be used for some additional customization.
Default location:

- On Windows: `%APPDATA%\Hex-Rays\IDA Pro`
- On macOS: `~/.idapro`
- On Linux: `~/.idapro`

## SIMD Speedups

HCLI installs the matching `sigmaker` wheel automatically for stable releases.
For a manual install of a stable release, run `pip install sigmaker` in
IDA's Python environment. On supported Windows, Linux, and macOS systems, pip
selects the wheel for the active CPython version and architecture. SigMaker
uses the extension automatically when available. In 2.0, hover over
**Settings…** to see the loaded version and either **SIMD** or **no SIMD**.
For the release candidate, you can keep using the pure Python fallback
until a matching wheel is published.

### Compatibility and updates

The speedup wheel is optional. SigMaker validates the required native entry
points on the exact extension module it loaded before enabling SIMD. Newer
wheels also declare an API range; older wheels without that declaration remain
eligible when they provide the complete native contract. A stale, partial, or
incompatible wheel is disabled before it can affect a search; the pure-Python
implementation continues with the same results.

In interactive IDA, SigMaker shows one update prompt per process with the
loaded extension path and the applicable command:

- HCLI install: `hcli plugin upgrade SigMaker`
- Manual or standalone install:
  `"<IDA Python from sys.exec_prefix>" -m pip install --upgrade "sigmaker==<plugin version>"`

Restart IDA after updating. The manual command intentionally derives its
interpreter from `sys.exec_prefix`; embedded IDA hosts can report `ida.exe` as
`sys.executable`, which cannot run pip. If updating does not resolve the
problem, open an [issue](https://github.com/mahmoudimus/ida-sigmaker/issues)
and include the path from the prompt.

Library and headless users need no special setup. SigMaker never opens an IDA
dialog outside the graphical plugin. An absent extension is bypassed silently;
a discovered stale or incompatible extension is logged, then bypassed
automatically.

## Requirements

- IDA Pro 9.0+
- IDA Python
- Python 3.10+

### Processor support

SigMaker creates and searches byte signatures using IDA's decoded
instructions. Its operand wildcarding has architecture-specific rules for:

- x86 and x64
- ARMv6-M Thumb (Cortex-M0)
- ARMv7 A32
- AArch64
- MIPS and MIPSEL

Other IDA processor modules use the generic operand wildcarding behavior.
Architecture-specific rules keep stable opcode and register bytes exact while
wildcarding address-bearing bytes according to IDA's operand metadata. The ARM
variants above are exercised through checked-in ELF objects and real IDALIB
decoding rather than processor mocks alone.

## What is a "sigmaker"?

SigMaker stands for “signature maker.” A signature is a sequence of bytes with optional wildcards. For example,
`E8 ? ? ? ? 48 89 C7` lets the four bytes after `E8` vary. This can help
you find the same code after a rebuild changes a call target. Check the
matches in each build before relying on the result.

## Usage

Press **Ctrl-Alt-S** or choose **Edit → Plugins → Signature Maker (py)** to
open or focus SigMaker. Opening the window leaves the clipboard unchanged.

For one-step generation, choose **SigMaker → Signature at cursor** in the
disassembly context menu. This prints the result in IDA's Output window and
copies your preferred format. To assign your own shortcut, find **Signature
at cursor** (`pysigmaker:create_cursor`) in IDA's shortcut editor. It has no
default binding.

![Disassembly right-click context menu showing the SigMaker submenu](assets/ux/context-menu.png)

On **Create**, the main button uses the active selection first, then
references for a data item or the cursor address for code. Use the arrow
beside it to run a different mode. Selecting a range defaults to **Entire
selection**. The button repeats your chosen selection mode until the range
changes.

![Create tab with the Generate dropdown menu open](assets/ux/generate-menu.png)

| Settings | Wildcardable Operands | About |
| --- | --- | --- |
| ![Settings dialog showing SIMD status](assets/ux/settings.png) | ![Two-column Wildcardable Operands dialog](assets/ux/operands.png) | ![About dialog showing version and SIMD status](assets/ux/about.png) |

| Mode | What it generates |
| --- | --- |
| **At cursor** | A pattern starting at the cursor that grows until unique. |
| **Shortest unique in function** | The shortest unique pattern in the entry chunk. The editor shows its offset from the function entry. If no pattern qualifies, SigMaker tries cross-references. |
| **From function entry** | A pattern starting at the function entry that grows until unique, without leaving the entry chunk. |
| **Entire function** | A full-length pattern for each function chunk, even if a shorter prefix is unique. ([Screenshot](assets/ux/entire-function.png) · [Split function](assets/ux/split-function.png)) |
| **From cross-references** | Signatures for instructions that reference the cursor address. |
| **Entire selection** | A pattern covering every selected byte, even if a shorter prefix is unique. ([Screenshot](assets/ux/entire-selection.png)) |
| **Shortest unique in selection** | A unique pattern anywhere within the range. The editor shows its offset from the selection start. ([Screenshot](assets/ux/shortest-selection.png)) |
| **Unique from selection start** | A pattern that grows from the first selected byte until unique, staying inside the selection. ([Screenshot](assets/ux/selection-start.png)) |

For **Entire selection** above 512 bytes, Create previews the first 128 bytes
and leaves the clipboard unchanged. **Unchecked** means SigMaker has not
searched for the pattern. Choose **Check uniqueness** to search for the full
pattern, **Copy all** to copy it, or **Export…** to save it in the displayed
format. IDA's **Copy selection as signature** command still targets the full
range.

For **Entire function**, place the cursor anywhere inside the function.
If IDA defines a single chunk, SigMaker copies the pattern in your preferred
format. A full-length pattern can still match multiple locations.

For a **Split function**, the selector above the editor lists the entry chunk
first, then the other chunks in address order. A gap can contain unrelated
code, so SigMaker never joins the chunks or fills the gap with wildcards.
It prints each pattern in Output and leaves the clipboard unchanged.
Switching chunks preserves your wildcard edits. **Copy**, **Find matches**
and **Add to project** use only the selected chunk. A shared tail can belong
to several functions, so a match there does not identify a unique owner.

The **Search** tab keeps its matches separate, so you can return to **Create**
without losing the generated signature.

When a window opens, SigMaker uses the IDA disassembly view’s monospace font
for signatures, addresses and symbols. If the view or font is unavailable,
it tries JetBrains Mono, Cascadia Mono, IBM Plex Mono, Menlo, Consolas and
the system monospace font, in that order. No font installation is required.

The editor opens in compact view. Each group starts with the instruction
mnemonic and its hexadecimal offset from the signature start. **Show operands**
switches to one instruction per line. SigMaker remembers that choice.
IDA supplies the instruction boundaries, including the ARM or Thumb mode at
each address. Data and incomplete instructions appear as raw bytes.
Long signatures wrap between instructions. **Previous** and **Next**
page through long editable signatures without changing which bytes are copied.

| Interaction | Result |
| --- | --- |
| Click a byte | Toggle between its original value and a wildcard. |
| Shift-click a second byte | Wildcard the inclusive range, or restore it if all its bytes are wildcards. |
| Click a mnemonic | Apply the same rule to the entire instruction. |
| Hover over an operand in expanded view | Highlight known encoding bytes. Several operands can share one byte. Unmapped operands have no highlight. |
| Double-click an offset | Jump to that address in IDA. |
| **Undo** or **Ctrl+Z** | Undo one edit. |
| **Reset** | Restore the original wildcard mask. |

Changes affect only the working signature. Choose an output format and click
**Copy** to put the full edited text on the clipboard. **Recent** keeps the
original generated signatures, including results from **Signature at cursor** while
the window was closed.

After an edit, the quick check stops at the second match. **2+ matches**
means the pattern is ambiguous. Use **Find matches** for the full count and
addresses. Use an explicit check for patterns with fewer than four fixed
bytes, signatures over 512 bytes, or databases over 512 MiB. Keep at
least one byte fixed. A segment-scoped
check stays anchored to the signature's original segment. Uniqueness in
one database does not establish uniqueness in another build.

| Signature type | Example preview |
| --- | ----------- |
| IDA Signature | `E8 ? ? ? ? 45 33 F6 66 44 89 34 33` |
| x64Dbg Signature | `E8 ?? ?? ?? ?? 45 33 F6 66 44 89 34 33` |
| C Byte Array Signature + String mask | `\xE8\x00\x00\x00\x00\x45\x33\xF6\x66\x44\x89\x34\x33 x????xxxxxxxx` |
| C Raw Bytes Signature + Bitmask | `0xE8, 0x00, 0x00, 0x00, 0x00, 0x45, 0x33, 0xF6, 0x66, 0x44, 0x89, 0x34, 0x33  0b1111111100001` |

### Finding XREFs

Place the cursor on the target address and choose **From cross-references** from the
**Create** menu. SigMaker lists the shortest signatures for references to that
address. Select a row to copy its signature with the copy button, or double-click
the row to jump to the reference.

### Signature searching

[View the Search tab and match list](assets/ux/search.png)

Press **Ctrl-Alt-F** to focus the **Search** tab. If the floating window is
closed, this shortcut opens a compact search dialog. Paste a signature in any
of the four formats above and press **Enter**. Enable **Current segment only**
to restrict matches to the segment containing the cursor.

SigMaker searches after a short pause when the pattern has at least four
fully specified bytes and the database segments total at most 512 MiB.
Press **Enter** to search immediately in any database. Editing the pattern
or changing the scope clears stale matches.
Double-click a match or select it and press **Enter** to jump to its address.

You can use nibble wildcards such as `48 4? ?F 90`.

Nibble wildcard search works with or without the optional SIMD speedups. Without
the speedup wheel, SigMaker finds the longest exact-byte run with the standard
library's C-speed byte search and verifies the remaining nibble masks in Python.
The pattern must therefore contain at least one exact byte, and patterns whose
best exact run is very common can be substantially slower without SIMD.

### Carry names across builds with Project

[Project table](assets/ux/project.png) · [Import preview](assets/ux/import.png) · [Rename review](assets/ux/rename.png)

1. On **Create**, choose **Add to project…** to name the edited signature.
   Or open **Project → Named table…** and enter one line per signature,
   such as `Game::Player::Tick = 48 8B ? 90`. In a table, use
   [double quotes](#input-format) for complex names such as
   `"Player::~Player" := 48 8B ? 90`. In **Add to project…**, enter the name directly.
2. **Save to IDB** stores the working project in the open database.
   **Export JSON…** writes a portable copy without updating the IDB.
   Unsaved session changes disappear when you close the database.
3. Open the new build and choose **Import JSON…** or **Import from another IDB…**.
   Review the matches across the entire open database. **Import into session**
   replaces the working project and leaves IDB storage and names unchanged.
   Use **Resolve all** to refresh matches after editing the database.
4. Choose **Review renames…** and compare **Match** with **Rename at**.
   **Matched address** (the default) names the first byte of the match.
   Choose **Containing function** to name the function entry instead. In the
   [example](assets/ux/rename.png), `Player::Tick` matches at `0x140001012`,
   two bytes past the entry at `0x140001010`. A match outside a function or in a shared tail with
   multiple owners cannot identify a single function. Both modes require a
   unique match. Changing modes clears your selections and the override.
   Check each destination before selecting it. Duplicate names, conflicting
   destinations and names already in use block renaming. Replacing user names
   requires enabling the override and selecting each replacement individually.
5. **Apply** rechecks the plan before writing names. If IDA rejects a rename,
   SigMaker stops and reports the count. Earlier changes remain in place.
   **Preview IDAPython…** lets you export the selected changes as a standalone
   script for the reviewed input. The script checks the input digest, matches,
   rename destinations and names before writing. Exporting it runs no renames.

Project reads small sections of the database on IDA's main thread and scans
the copied bytes in a Qt worker. No separate Taskr installation is required.
In **Settings → Project cache (MiB, 0 = off)**, choose how many MiB of segment
bytes Project may retain after a complete scan. The default is **128 MiB**.
Set **0** to disable caching. Lowering the limit drops snapshots that no
longer fit. Closing the window or database clears the cache.
Repeat scans check the database
revision and segment layout, then rescan the bytes and look up current names.
Larger databases, active debugging sessions and hosts without the required
change notifications use live reads. Applying renames and exporting a rename
script always recheck live bytes.

Choose **Cancel resolution** to discard the pending results and keep the
previous review. If the database changes during a scan, resolve again.
Project stops at the second match for each signature and shows **Ambiguous (2+)**.
Use **Search** to see every matching address.

Direct IDB import requires a **closed, trusted `.i64`** with a saved SigMaker
project. A separate Python process opens a temporary copy using IDALib.
To select an interpreter, set `SIGMAKER_IDALIB_PYTHON` to the absolute path
of a Python executable with `idapro` installed before launching IDA.
Use JSON if IDALib is unavailable. Projects support up to 10,000 entries
and 4 MiB of JSON. Project preserves each original name across builds,
including spaces and punctuation. Names must be nonblank and contain at most
16,384 printable Unicode characters.

#### When IDA rejects a name

A signature can match uniquely even if the destination IDB rejects its name.
Select the blocked row and choose **Name help…**. SigMaker keeps the original name and
excludes that row from renames and exported scripts.

If IDA disallows a character, check `NameChars` and `MangleChars` in your
[personal configuration](https://hex-rays.com/blog/igors-tip-of-the-week-33-idas-user-directory-idausr).
IDA loads `$IDAUSR/cfg/ida.cfg` after its installed configuration. You can
override individual directives there without editing the shipped file.
SigMaker never changes these settings. Changing the character rules won't
resolve a reserved name or a conflict with an existing symbol.

### Signature Configuration

Choose **Settings…** in the floating window to set your preferred clipboard
format, operand wildcard rules, default segment scope, signature length limits
and prompts. Use **Operand types…** to choose which operand types SigMaker can
wildcard. SigMaker saves preferences, including **Show operands**, as JSON
in IDA's registry under `SigMakerSettings.v1`. These preferences apply across
IDA databases. On macOS and Linux, IDA normally stores them in
[`~/.idapro/ida.reg`](https://python.docs.hex-rays.com/ida_registry/index.html).
On Windows, IDA uses the Windows registry.

**Save to IDB** stores the project in the current database. **Recent** keeps
up to ten signatures in memory for the current session. SigMaker does not
create or require a SQLite database.

## Performance

### Background reading

- [IDA Pro and Cython: super-charging the work-horse of reverse engineering](https://mahmoudimus.com/blog/2025/08/ida-pro-and-cython-super-charging-the-work-horse-of-reverse-engineering/) covers how the optional SIMD speedups were built.
- [Growing a unique function signature without rescanning the binary](https://mahmoudimus.com/blog/2026/05/growing-a-unique-function-signature-without-rescanning-the-binary/) explains the search algorithm, with interactive visualizations.
- [How do you know your Cython hot loop is fast enough?](https://mahmoudimus.com/blog/2026/05/how-do-you-know-your-cython-hot-loop-is-fast-enough/) shows how I measured the memory bandwidth limit.

SigMaker's "find the shortest unique signature for the current function" search has been heavily optimized. On a real 16 MB module, a single worst-case function search once took **462 seconds (7.7 minutes)**. A stack of four optimizations brought the heaviest searches down to the tens-of-seconds range and typical ones to near-instant. One user [reported](https://github.com/mahmoudimus/ida-sigmaker/issues/27#issuecomment-4577775008) the progress wait-box now "barely show[s] up for a 26 byte signature."

The full derivation, including the match-set math, the counting-sort index, the selectivity proof, and what is novel about the approach, is written up in **[ALGORITHM.md](./ALGORITHM.md)**.

### Benchmarks

Measured on the largest function (8486 bytes) of a 16 MB module via native idalib on Apple Silicon. The effects are cumulative across the four phases:

| Optimization | Effect | PR |
| --- | --- | --- |
| Phase 1: seed-then-refine candidate refinement | ~13x faster function search | [#33](https://github.com/mahmoudimus/ida-sigmaker/pull/33) |
| Phase 2: 2-byte bucket position index | additional ~2.48x on large databases, widening as the database grows | [#35](https://github.com/mahmoudimus/ida-sigmaker/pull/35) |
| Phase 3: dynamic seed selection (1- or 2-byte) | per-anchor seed scans cut from 206 to 2 | [#36](https://github.com/mahmoudimus/ida-sigmaker/pull/36) |
| Phase 4: Cython in-place refinement | per-byte refinement ~14 s to ~0.28 s (~50x); function total ~24 s to ~15.6 s | [#36](https://github.com/mahmoudimus/ida-sigmaker/pull/36) |

Signature output is byte-identical before and after every optimization. The test suite cross-checks each fast path against a brute-force oracle and diffs the generated signatures across the entire test binary.

### How it works

A short tour (see [ALGORITHM.md](./ALGORITHM.md) for the math):

- **Seed, then refine.** The set of database matches can only shrink as a signature grows, so instead of rescanning the whole database for every candidate length, SigMaker scans once to seed a candidate set and then filters that set in place as each byte is appended.
- **Index the database once.** A counting-sort index over every adjacent byte pair lets the seed be drawn from the *rarest* exact run in the pattern, in time proportional to that run's frequency rather than to the database size. The same index serves both 1-byte and 2-byte runs for free, so the most selective anchor is always chosen.
- **Push the hot loops into C.** With the optional `pip install sigmaker` SIMD wheel, the index build and the per-byte refinement run as `nogil` C over typed buffers with zero per-call allocation, and the raw byte scan uses AVX2/NEON/SSE2. Without the wheel, pure-Python fallbacks produce identical results.

## Using SigMaker as a library

Beyond the IDA plugin, `sigmaker` is imported directly as a Python library by other tools (for example, batch signature-generation pipelines). The core types are usable from any IDAPython or idalib context:

```python
import sigmaker

cfg = sigmaker.SigMakerConfig(
    output_format=sigmaker.SignatureType.IDA,
    wildcard_operands=True,
    continue_outside_of_function=False,
    wildcard_optimized=True,
    ask_longer_signature=False,
)
result = sigmaker.SignatureMaker().make_signature(ea, cfg)
print(f"{result.signature:ida}")   # IDA-style string
print(len(result.signature))       # byte length

# Cross-references:
xrefs = sigmaker.XrefFinder().find_xrefs(ea, cfg)
for gen in xrefs.signatures:
    print(str(gen.address), f"{gen.signature:ida}")
```

### Batch search API

#### Why batch search?

Signatures are usually maintained as a collection. After a binary update, you
need to know which patterns still match, which became ambiguous, and which no
longer match. Searching each pattern separately repeats scan setup and leaves
you to compare the results by hand. Batch search accepts the collection once
and returns one result per pattern in input order.

The batch layer adds little overhead:

- A current profile of `BatchSignatureSearcher.from_text()` parsed a 5,003-line
  mixed paste into 5,000 entries in 16.0 ms median, or roughly 312,000 entries
  per second.
- The requested segment buffer is loaded once and reused for every unique
  normalized pattern. This design follows real-binary profiling of signature
  generation where loading segments before every uniqueness check consumed 84%
  of total generation time.
- Duplicate normalized patterns share their match results, and file offsets are
  resolved only when a caller or formatter requests them. A performance
  [regression test](./tests/performance_test.py) constructs a 100,000-hit batch
  result while asserting that search performs no file-offset lookups.

These are focused measurements of parsing, scan setup, and result construction.
End-to-end search time still depends on the binary, search scope, patterns, and
whether SIMD speedups are available.

#### Search a batch

Batch search is available to IDAPython and idalib scripts:

```python
import sigmaker

text = """
print = "48 8B ?? ??"
update := E8 ? ? ? ? 48 89 C7
tick = 90;90;CC
draw = "48 89 C7"
48 8B ?? ?? 89
"""

results = sigmaker.BatchSignatureSearcher.from_text(text).search()
print(results)            # text
print(f"{results:text}")  # registered text formatter
print(f"{results:csv}")   # registered CSV formatter
print(f"{results:json}")  # registered JSON formatter

for result in results:
    print(result.display_name, result.status, result.match_count)
    print(result.raw_pattern, result.search_pattern, result.normalized_signature)
    for hit in result.matches:
        file_offset = result.file_offset_for_match(hit)
        file_offset_text = (
            "unavailable" if file_offset is None else f"0x{file_offset:X}"
        )
        print(f"{hit:ea}", f"{hit:rva}", file_offset_text)
```

#### Input format

Each non-empty line is one signature:

- **Unnamed pattern:** Write the pattern by itself. The result is labeled with
  its source line.
- **Named pattern:** Use `name := pattern` or `name = pattern`. Simple
  identifiers and qualified names like `Player::Tick` can be unquoted.
- **Quoted name:** Use a JSON string with either separator, for example
  `"std::vector<int>::operator=" = 48 89 C7` or `"runtime.(*Func).FileLine" := E8 ? ? ? ?`.
  Escape a literal double quote as `\"` and a backslash as `\\`.
  Inside the quotes, `=`, `:=`, `#` and `//` are part of the name.
- **Quoted pattern:** The right-hand side may also be quoted, as in
  `update = "E8 ? ? ? ? 48"`.
- **Comments:** `#` and `//` comments are ignored outside quoted strings.
  Markdown fence lines are also skipped, which makes snippets from issues and
  notes safe to paste.
- **Entry boundary:** Only a newline starts a new entry. A semicolon remains a
  byte separator, so `tick := 90;90;CC` is one signature.
- **Source text:** SigMaker does not parse declarations, infer signatures from
  prose, or join a signature across multiple lines.

`SignatureSearcher.from_many(text)` returns the parsed per-pattern searchers if
you need to inspect names and source lines before searching.
`BatchSignatureSearcher.from_text(text)` uses it internally.

Each line uses the same strict parser as regular signature search. Supported
forms include:

```text
48 8B ? ?? 4? ?F
488B??9090
488B4??F90
48,8B;?;90
\x48\x8B\x00\x48\x89 xx?xx
0x48, 0x8B, 0x00, 0x48, 0x89 0b11011
(48 8B ? 90)
```

Compact input may omit separators only when the complete pattern consists of
two-character cells: `HH`, `??`, `H?`, or `?H`. For example, `488B??9090`
parses as `48 8B ? 90 90`.

The strict parser rejects ambiguous input instead of guessing:

- Single nibbles, such as `E 8 4`.
- Odd-length compact input, such as `488B?9090`.
- Input that mixes glued and separated cells, such as `488B ?? 90`.
- Long integer notation, such as `0x488B9090`.
- Colon, pipe, or hyphen separators.
- Declaration text and random prose.

An invalid pattern becomes an error on that entry; it does not abort the rest
of the batch. Every searchable pattern must contain at least one exact byte.
An all-wildcard pattern such as `?? ?? ??` is rejected because it matches almost
everywhere and is not a useful search key.

#### Results

`BatchSearchResults` is iterable and preserves input order. `list(results)`
returns the per-pattern `SearchResults` objects. Each entry contains:

- **Identity and input**
  - `name` and `source_line` identify the entry.
  - `raw_pattern` contains the extracted user input.
- **Parsed patterns**
  - `search_pattern` is the parsed SigMaker pattern used for display.
  - `normalized_signature` is the canonical matcher and cache pattern.
  - `signature_str` remains a compatibility alias for `search_pattern`.
- **Outcome**
  - `status` is `matched`, `no_matches`, or `error`.
  - `matches` is the list of matching addresses.
  - `error` contains the per-entry failure, when present.

Nibble masks such as `4?` and `?F` are preserved in both parsed and normalized
patterns. A full-byte wildcard displays as `?` in `search_pattern` and as `??`
in `normalized_signature`.

#### Match addresses and offsets

Each `Match` still behaves like an `int`, so existing address-based code keeps
working. It also carries optional RVA and file-offset metadata and supports:

- `f"{hit:ea}"` for the absolute effective address.
- `f"{hit:rva}"` for the module-relative virtual address.
- `f"{hit:fileoffset}"` for the input-file offset.

Search populates the RVA directly. File offsets are lazy because IDA resolves
them one address at a time. Call `result.file_offset_for_match(hit)`, or let a
formatter resolve the hits it emits. Each result caches both successful and
unavailable lookups.

Batch search itself performs no file-offset lookups. The text formatter resolves
only previewed hits; CSV and JSON resolve every exported hit. `:rva` and
`:fileoffset` do not fall back to `:ea`, since that would label an absolute
address as a derived offset. When the requested metadata is absent from the
`Match`, formatting returns `repr(hit)`, which still includes the effective
address.

#### Scope, buffer reuse, and cancellation

- With SIMD speedups, a batch lazily copies the requested segment or all
  segments once, then reuses that buffer for every unique normalized pattern.
- Without SIMD speedups, nibble wildcard patterns use the same shared-buffer
  path. Ordinary IDA-compatible patterns continue through IDA's native search.
- `batch.search(scope_ea=ea)` limits the scan to the containing segment, using
  the same fallback policy as ordinary signature search.
- A caller may pass a preloaded `buf`. Supplying both `buf` and `scope_ea` is
  rejected because SigMaker cannot prove that the buffer represents that
  segment.
- Canceling a batch raises `UserCanceledError`. Partial hits are not cached or
  exported as a completed entry.

#### GUI and headless embedding

For a single vendored file, use the release asset or [build it from source](#build-from-source).
The standalone file keeps the engine before `class Profiler:` for hosts that
strip the UI. A normal `import sigmaker` uses the package modules directly.

`SignatureSearcher` and `BatchSignatureSearcher` select their default services
once from the host:

| Host | Search progress and cancellation |
| --- | --- |
| Graphical IDA (`idaapi.is_idaq() is True`) | IDA wait box and Cancel button |
| idalib | Headless no-op services |
| Missing or failed `is_idaq()` probe | Headless no-op services |

The interactive plugin also installs IDA-backed services explicitly while it
runs an action. Direct calls from IDAPython therefore retain their existing UI,
while idalib and stripped embedders do not call `idaapi.user_cancelled()`.

Under idalib, no search-specific configuration is required. Initialize IDA
before importing SigMaker, then use the same search API:

```python
import idapro
import sigmaker

results = sigmaker.BatchSignatureSearcher.from_text(text).search()
```

To force headless search even inside graphical IDA, scope an empty service set
to the operation:

```python
with sigmaker.UIServices.use(sigmaker.UIServices()):
    results = sigmaker.BatchSignatureSearcher.from_text(text).search()
```

An embedder may instead provide its own progress context or cancellation
predicate. The predicate is resolved once before each scan loop and polled at
the existing cancellation stride, so injection does not add a context lookup
to every match:

```python
services = sigmaker.UIServices(
    cancel_requested=cancel_event.is_set,
)

with sigmaker.UIServices.use(services):
    results = sigmaker.BatchSignatureSearcher.from_text(text).search()
```

`progress` is any callable that accepts the progress message and returns a
context manager. Within an explicitly constructed `UIServices`, omitted fields
use their headless no-op defaults.

`UIServices` isolates search-side UI behavior. It does not remove the plugin's
Form, action, or menu classes from the full module; producing a distributable
engine-only source file remains a separate packaging concern.

#### Display and export

`str(results)` and `f"{results:text}"` use the human-readable text formatter.
`BatchSearchResults.display()` writes that format to `idaapi.msg` by default, or
writes any selected formatter to a text file-like object or callable sink:

```python
import io

buf = io.StringIO()
results.display(output=buf, formatter="json")
payload = buf.getvalue()
```

The built-in formats are:

- `text` and `.txt` for a human-readable summary with a bounded match preview.
- `csv` and `.csv` for spreadsheets and line-oriented tooling.
- `json` and `.json` for structured interchange.

The built-ins intentionally stop at common interchange formats. Project-specific
layouts belong in registered formatters, so a team can decide how to name
symbols, handle ambiguous matches, and emit EAs, RVAs, or file offsets without
changing SigMaker core. Loadable examples live in [`examples/`](./examples/).

### Custom batch search formatters

Output conventions vary between reverse-engineering projects. One project may
need debugger labels, another C declarations, and another a module-relative map
for a loader. The formatter registry lets those conventions remain local while
still supporting `results.format(...)`, f-strings, `display()`, and suffix-based
file export.

Register a formatter with a name and any file suffixes it owns:

```python
import sigmaker


@sigmaker.BatchSearchFormatter.register("labels", suffixes=(".labels",))
class LabelFormatter:
    def format(self, results: sigmaker.BatchSearchResults) -> str:
        lines = []
        for result in results:
            if len(result.matches) != 1:
                continue
            name = result.name or result.display_name
            hit = result.matches[0]
            address = f"{hit:rva}" if hit.rva is not None else f"{hit:ea}"
            lines.append(f"{name}: {address}")
        return "\n".join(lines) + "\n"
```

After registration, `results.format("labels")` and `f"{results:labels}"` use the
formatter by name. Exporting to `something.labels` selects it by suffix.
Formatter classes are instantiated once at registration time; formatter objects
can be registered the same way.

#### Registration safety

Formatter registration guards existing behavior, including the built-in
`text`, `csv`, and `json` formats:

- Formatter names and export suffixes must be unique.
- A conflicting registration raises `ValueError` before either registry is
  changed. The error points to `override=True` when replacement is intentional.
- `override=True` is required to replace an existing name or rebind an existing
  suffix:

```python
@sigmaker.BatchSearchFormatter.register(
    "labels",
    suffixes=(".labels",),
    override=True,
)
class ReplacementLabelFormatter:
    ...
```

One `override=True` covers both the formatter name and its listed suffixes.
Existing suffixes that already point to a replaced name remain valid. This
makes replacement explicit without silently disconnecting other suffixes.

#### Loading personal formatters

To install a formatter permanently, paste its registration code into
`$IDAUSR/idapythonrc.py`. IDA sources that file during startup, so personal and
project-specific formats are available in each new IDA session.

If `sigmaker` is not already importable from your IDA Python environment, add
the SigMaker plugin directory to `sys.path` before the formatter code.

See
[`examples/batch_search_c_formatter.py`](./examples/batch_search_c_formatter.py)
for a complete C-style formatter template that emits absolute EAs, RVAs, and
file offsets while keeping C output out of the built-in format list.

### Stability contract

Project is opt-in. Importing `sigmaker` and using the existing library APIs
leave the Project UI, netnodes, interpreter discovery and IDALib helper
inactive. The public API and default signature generation are unchanged.

If you embed `sigmaker`, you can rely on the following. These guarantees are
checked before any change to the public surface:

- **Append-only configuration**
  - `SigMakerConfig` fields are never reordered or removed.
  - New behavior arrives as new fields with safe defaults, so existing
    constructions keep working.

- **Stable public names**
  - Signature generation
    - `SignatureMaker`
    - `SigMakerConfig`
    - `SignatureType`
      - Stable members: `IDA`, `x64Dbg`, `Mask`, and `BitMask`.
    - `Signature`
      - Stable behavior: `__len__` and `__format__`.
    - `GeneratedSignature`
      - Stable attributes: `signature`, `address`, `status`, and `match_count`.
    - `GenerationPolicy`
    - `GenerationStatus`
  - Cross-reference generation
    - `XrefFinder`
    - `XrefGeneratedSignature`
      - Stable attribute: `signatures`.
  - Signature search
    - `SignatureSearcher`
      - Stable attributes: `input_signature`, `name`, and `source_line`.
    - `SearchResults`
      - Stable attributes: `matches`, `signature_str`, `raw_pattern`,
        `search_pattern`, and `normalized_signature`.
      - Stable method: `file_offset_for_match`.
    - `Match`
      - Stable attributes: `address`, `rva`, and `file_offset`.
      - `__str__` returns the hexadecimal address.
      - `__format__` supports `ea`, `rva`, and `fileoffset`.
    - `UIServices`
      - Stable attributes: `progress` and `cancel_requested`.
      - `current()` returns the services active in the current context.
      - `use(services)` scopes services to one context and restores the
        previous value on exit.
  - Optional SIMD compatibility
    - `SIMD_SPEEDUP_AVAILABLE` reports whether a validated native backend was
      loaded during import.
    - `from sigmaker._speedups import simd_scan` remains available when the
      matching optional speedups wheel is installed.
  - Batch search
    - `BatchSignatureSearcher`
      - Stable attributes: `input_text` and `searchers`.
    - `BatchSearchResults`
      - Stable behavior: `__str__` and `__format__`.
    - `BatchSearchFormatter`

- **Stable method signatures**
  - Signature generation
    - `SignatureMaker.make_signature(ea, cfg, end=None, *, progress_reporter=None, policy=GenerationPolicy.strict(), buf=None)`
  - Cross-reference generation
    - `XrefFinder.find_xrefs(ea, cfg)`
    - `XrefFinder.count_code_xrefs_to(ea)`
    - `XrefFinder.iter_code_xrefs_to(ea)`
  - Signature search
    - `SignatureSearcher.from_signature(input_signature, *, name=None, source_line=0)`
    - `SignatureSearcher.from_many(text)`
    - `UIServices.current()`
    - `UIServices.use(services)`
  - Batch search
    - `BatchSignatureSearcher.search(*, buf=None, scope_ea=None)`

- **Stable format specifications**
  - Signature formats keep producing their current output exactly:
    - `f"{sig:ida}"`
    - `f"{sig:x64dbg}"`
    - `f"{sig:mask}"`
    - `f"{sig:bitmask}"`
  - Batch search keeps the registered built-in formatter names:
    - `text`
    - `csv`
    - `json`

- **Byte-identical defaults**
  - Production defaults are unchanged across optimizations.
  - A script that does not opt into a new flag gets byte-identical signatures
    to previous versions.

### Used by

Projects that build on or embed the `sigmaker` library:

- [mrexodia/ida-pro-mcp](https://github.com/mrexodia/ida-pro-mcp), an AI reverse-engineering MCP server (8.9k+ stars), vendors a stripped, engine-only copy of `sigmaker` and exposes signature tools through `SigMakerConfig`, `SignatureType`, `SignatureMaker().make_signature`, and `XrefFinder().find_xrefs`.
- [koyzdev/sigdrift](https://github.com/koyzdev/sigdrift) is a batch signature-generation script that imports the library and calls `SignatureMaker().make_signature(ea, SigMakerConfig(...))` and `XrefFinder()`, formatting results via `f"{sig:ida}"` and `f"{sig:mask}"`.

Building something on top of `sigmaker`? Open a PR or an issue and I will add it here.

## Acknowledgements

Thank you to [@A200K](https://github.com/A200K)'s [IDA-Pro-SigMaker](https://github.com/A200K/IDA-Pro-SigMaker) plugin, which served as inspiration and the basis for the initial port of this plugin. I would also like to acknowledge [@kweatherman](https://github.com/kweatherman)'s [sigmakerex](https://github.com/kweatherman/sigmakerex) as independent prior work within the SigMaker ecosystem. While the initial port did not draw from sigmakerex, members of the community later requested compatibility and feature parity with parts of its functionality (for example, see [issue #17](https://github.com/mahmoudimus/ida-sigmaker/issues/17)). As documented in [sigmakerex's README credits](https://github.com/kweatherman/sigmakerex#credits), there is a long history of SigMaker authors and contributors, and I would like to thank and acknowledge them as well:

> thanks to the previous creators of the original SigMaker tool back from the gamedeception.net days up to the current C/C++ and Python iteration authors:
> P4TR!CK, bobbysing, xero|hawk, ajkhoury, and zoomgod et al.
>
> Thanks to Wojciech Mula for his SIMD programming resources.

## Development & Releases

### Coverage

The coverage badge reports the latest combined pure-Python unit and IDA
integration report from the primary IDA 9.3 test job. Both IDA 9.3 and IDA 9.2
jobs enforce a 90% line-and-branch coverage floor with `coverage.py`; the
badge is a convenient summary, while the CI gate is authoritative. The
workflow authenticates its Codecov upload with GitHub OIDC, so maintainers do
not need to copy a Codecov token into repository secrets. Forked pull requests
use Codecov's public tokenless path when available; coverage upload is
non-blocking, while the local 90% CI gate remains authoritative.

### Contributing

For interface changes, follow the [SigMaker UI style guide](docs/ui-style-guide.md).
It covers native themes, editor interactions, table density and cross-platform
layout checks.

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Test thoroughly
5. Submit a pull request

Edit the Python package under `src/sigmaker/`. The floating window lives in
`_window.py`, the signature editor in `_editor.py`, and Project controls in
`_project_ui.py`. HCLI uses `plugin.py` to load the local package. Releases
assemble the same sources into `sigmaker.py`. Regenerate this file after
changing the package if you test a manual installation.

The version lives in one place, `__version__` in `src/sigmaker/__init__.py`. To keep `ida-plugin.json` in step with it automatically, enable the repo's git hook once per clone:

```bash
git config core.hooksPath .githooks
```

The pre-commit hook (`.githooks/pre-commit`) runs
`tools/sync_plugin_version.py`, which copies `__version__` into both the HCLI
manifest version and its exact `sigmaker==VERSION` dependency, then stages the
manifest. CI checks the same contract as a backstop for commits that skip the
hook.

## Contact

ping me on x [@mahmoudimus](https://x.com/mahmoudimus) or you may contact me from any one of the addresses on [mahmoudimus.com](https://mahmoudimus.com).
