# Moving from SigMaker 1.17.2 to 2.0.0-rc.1

If you use the public Python API, keep your existing calls. If you install
from source or automate the old launcher, update those steps before switching.
The standalone plugin still includes the engine. A separate engine file is
outside the scope of [this candidate](https://github.com/mahmoudimus/ida-sigmaker/pull/106).

## Try the candidate

1. Close IDA. Keep your working 1.17.2 plugin outside the plugins directory
   and use a copy of your database for testing.
2. From the candidate checkout, run `python tools/build_standalone.py` with
   Python 3.10 or newer. Copy **dist/sigmaker.py** into your IDA plugins
   directory. The old shortcut of renaming `src/sigmaker/__init__.py`
   omits the window, editor and Project modules. You can also extract
   `sigmaker.py` from the **sigmaker-standalone** CI artifact for the
   exact commit you want to test.
3. Keep only one plugin active. If HCLI manages your existing installation,
   use a separate IDA user directory for the standalone trial. The latest
   stable download and HCLI catalog may still serve 1.x.
4. Restart IDA and press **Ctrl-Alt-S**. Open **Settings** and check your
   output format, wildcard rules and segment scope before generating.

SIMD remains optional. You can test with Python alone. SigMaker validates
a detected extension and falls back to Python if validation fails. Use a
matching wheel in IDA's Python environment if available. The
[README](../README.md) covers installation paths and speedup diagnostics.

## Replace launcher steps and shortcuts

In 1.17.2, **Ctrl-Alt-S** opened a modal form. You chose an action and
confirmed it. In this candidate the same shortcut and `SigMakerPlugin.run`
open or focus the floating window and leave your clipboard alone.

For one-step generation, right-click in disassembly and choose
**SigMaker → Signature at cursor**. This prints the result and copies
your preferred format. Assign it a key in IDA's shortcut editor if you
use it frequently. It ships without a shortcut.

For macros, use the IDA action IDs below. Each suffix follows the
`pysigmaker:` prefix. For example, the cursor action is `pysigmaker:create_cursor`.

| 1.17.2 workflow | Candidate action | ID suffix |
| --- | --- | --- |
| Open launcher | Show SigMaker with **Ctrl-Alt-S** | `show` |
| Create unique signature | Signature at cursor | `create_cursor` |
| Find references | Xref signatures | `create_xrefs` |
| Copy range | Copy selection as signature | `copy_selection` |
| Enter a search pattern | Search for signature with **Ctrl-Alt-F** | `search` |
| Find function signature | Shortest unique in function | `create_function` |
| Set options in the launcher | Settings | `settings` |

The existing `pysigmaker:show` ID now opens the window. Code referencing
`SigMakerPlugin.ACTION_SHOW_SIGMAKER` should use `SigMakerPlugin.ACTION_SHOW`.
The pseudocode, profiling and cross-build IDs retain their names.

On **Create**, an active selection takes priority. Each new range starts
in **Entire selection** mode. Above 512 bytes the editor previews 128 bytes.
Choose **Copy all** to copy the full pattern. For functions, **From function
entry** (`function_entry`) grows a unique prefix and **Entire function**
(`entire_function`) produces one pattern per chunk.

## Check what gets saved

- **Settings** stores preferences across databases in IDA's registry under
  `SigMakerSettings.v1`. Re-enter any custom choices from the old form.
  **Recent** holds up to ten signatures for the session.
- **Project** is optional. **Import into session** replaces the working list.
  **Save to IDB** writes it to the current database. **Export JSON** saves
  a portable copy. Save or export before closing the database.
- **Resolve all** marks a second match as ambiguous. Review the match and
  destination before applying renames. **Matched address** targets the first
  matched byte. **Containing function** targets the function entry.

## Check scripts and embedders

The [public API contract](../README.md#stability-contract) covers generation,
search and formatting. Existing `SigMakerConfig` defaults and `Action` values
0 through 4 remain stable. Scripts that drove `SignatureMakerForm` need to
switch to the actions above or call the library directly.

- Keep using `SignatureMaker.make_signature`, `XrefFinder.find_xrefs` and
  `SignatureSearcher.from_signature`. Signature format names stay `ida`,
  `x64dbg`, `mask` and `bitmask`.
- `BatchSignatureSearcher.search` still accepts `buf` and `scope_ea`.
  Search and batch results retain every match. Built-in batch formatters
  remain `text`, `csv` and `json`. Named input also accepts double-quoted names.
- For single-file embedding, use the generated standalone file. Hosts that
  extract the engine can still split at `class Profiler:`. Headless
  calls default to silent progress and no cancellation requests. In a GUI
  host, wrap calls in `UIServices.use(UIServices())` to select those defaults.
  Ordinary library calls leave Qt windows, Project storage and IDALib
  discovery inactive.

## Roll back

Export any Project data you want to keep. Close IDA, remove the trial file
and restore the saved 1.17.2 plugin or return to your original HCLI user
directory. Restore the matching optional wheel if you changed it. Restart
IDA and check that **Ctrl-Alt-S** opens the launcher again. Replacing the
plugin leaves applied renames in the IDB. Open the original database copy
to return to its earlier names.

See the [changelog](../CHANGELOG.md) for the full candidate changes.
