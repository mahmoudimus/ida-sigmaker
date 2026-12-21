# Changelog

All notable user-visible changes to this plugin are documented here. The format is based on [Keep a Changelog](https://keepachangelog.com/), and this project adheres to [Semantic Versioning](https://semver.org/).

## [2.0.0-rc.3] - 2026-12-21

### Added

- Per-entry rename targets in **Project** review: pin individual entries to **Matched address** or **Containing function** (or leave on **Default** to follow the global toggle), so mid-function patterns for function names and struct offsets can be resolved, reviewed, applied, and exported together.
- Optional `"function"` boolean on JSON project entries (omitted when on **Default** for byte-compatible v1 JSON). Exported IDAPython rename scripts now preflight each row using its own target mode.

## [2.0.0-rc.2] - 2026-12-19

### Added

- Added `@OshidaBCF` to the **About** dialog shoutouts for testing large databases and dark themes.
- Added screenshots for the disassembly right-click context menu, **Generate** dropdown menu, **Settings**, **Wildcardable Operands**, and **About** dialogs in the README.

## [2.0.0-rc.1] - 2026-12-19

See the [migration guide](docs/migration-v2.md) for shortcut mappings,
script compatibility and rollback, and the [README](README.md) for setup.

### Backwards compatibility

- The public Python generation, search and formatting APIs and all four output formats remain compatible with 1.17.2. The assembled standalone file retains the `class Profiler:` boundary for embedders. Headless search still defaults to silent progress.

### Breaking changes

- **Ctrl-Alt-S** and `pysigmaker:show` open or focus the floating window. The modal launcher is gone. Macros that confirmed the form need to invoke an action such as `pysigmaker:create_cursor` directly.
- Manual source installs require the assembled `dist/sigmaker.py` from `python tools/build_standalone.py`. Renaming `src/sigmaker/__init__.py` alone omits the UI modules.

### Changed

- Code and signatures follow IDA’s disassembly font. If unavailable, SigMaker prefers JetBrains Mono, Cascadia Mono and IBM Plex Mono before platform defaults.
- **Ctrl-Alt-F** opens Search. Assign a shortcut to **Signature at cursor** in IDA to generate and copy in one step. The Create menu keeps cursor, function, xref and selection actions together. Settings persist across sessions.
- Inspect one output format at a time and switch formats without rerunning generation. Search keeps its own results. Recent signatures remain available during the session.
- Project groups import actions by source. About and Settings have more space between them and the tab border.
- Project scans copied bytes in a background worker and supports cancellation. Project marks a signature ambiguous after two matches. Search and the Python search APIs still return every match.
- Project reuses unchanged segment bytes across scans. The cache limit defaults to 128 MiB and can be changed in Settings or set to 0 to disable caching. Rename and script preflight always read the database again.

### Added

- Create can find the shortest unique pattern within a selection or start at its first byte. **Entire selection** remains the default for each new range.
- For selections over 512 bytes, **Entire selection** in Create previews 128 bytes and waits for you to copy, export or check the full pattern.
- Choose **From function entry** or **Entire function** on Create. For split functions, **Entire function** generates a separate editable signature for each chunk.
- Carry named signatures across builds with **Project**. Save to the current IDB, exchange JSON or import a saved project from a closed, trusted `.i64` using optional IDALib. Review matches before applying renames or exporting a standalone IDAPython script.
- **Review renames…** shows both the signature match and the rename destination. Choose **Containing function** to name the function entry when a signature matches inside it. **Matched address** remains the default.
- Project and batch search accept double-quoted names such as `"Player::~Player" = 48 8B ? 90`. Project preserves the original name across builds and offers `ida.cfg` guidance when the destination IDB rejects a character.
- Edit wildcards by byte, range or instruction. Compact groups follow IDA's instruction boundaries. Enable **Show operands** for disassembly rows and operand highlighting. Double-click an offset to jump to the source, use **Ctrl+Z** to undo, or **Reset** to restore the generated mask.
- Live checks report whether an edit still identifies the original address. **Find matches** opens the edited pattern in Search and preserves the original segment for scoped signatures.

### Fixed

- Dark CSS themes that leave Qt’s underlying palette light (such as `dp701` and older IDA themes on Windows) no longer produce white Project cards, white alternating table rows, or light-grey tool buttons. Controls and cards derive matching colors from the dialog’s effective theme without modifying IDA’s palette.
- **From cross-references** now copies searchable segments in cancellable 4 MiB chunks and shows `Loading searchable segments...` with MiB progress immediately instead of blocking before the wait box appears.
- **Settings…** and **Wildcardable Operands** are now theme-aware Qt dialogs (with a compact two-column operand grid). Both **Settings…** and **About…** (plus their button tooltips) display whether SIMD speedups are enabled, disabled (with diagnostic tooltip), or unavailable.

## [1.17.2] - 2026-12-16

### Fixed

- SigMaker now checks that the optional native scanner returns the earliest match. If a stale extension fails this check, SigMaker reports the problem and falls back to Python.

### Changed

- ARM64 scans skip lane-mask construction when a vector contains no candidates. Exact patterns with matching first and last bytes can use a different interior byte to filter candidates in repeated padding.
- The native scanner releases the Python GIL when scanning immutable bytes or contiguous views backed by bytes. Mutable buffers retain the GIL.

## [1.17.1] - 2026-12-15

### Fixed

- **Signature searches on ARM64 with the optional speedups (`pip install sigmaker`) could miss matches.** The NEON scan dropped most candidate positions, so a search could return a later address or none, match counts came out too low, and a signature could be reported unique when it was not. Results now match the pure-Python scanner on every architecture. x86 results were already correct. (#103)

### Changed

- **Much faster SIMD byte scanning.** The scanner now tests a whole 16 or 32-byte vector of start positions per step instead of re-checking almost the same vector one byte at a time. On a 32 MiB no-match scan this is about 40x faster than 1.17.0 on x86-64 and about 30x faster on Apple Silicon. (#103, #104)

## [1.17.0] - 2026-11-15

### Added

- **Cross-build signatures (AArch64).** Right-click in the disassembly, SigMaker > *Cross-build signature for function...*, and paste the same function from your other builds (raw hex or IDA listing lines with opcode bytes). SigMaker lines the builds up instruction by instruction: bytes identical everywhere stay exact, fields that changed (offsets, registers, immediates) are wildcarded field by field, and instructions the compiler moved are wildcarded whole. It then grows the signature until it is unique in the open database and shows whether it matches every pasted build before copying it. Scripts can use `CrossBuildSignatureMaker().make(ea, builds, cfg)` with `CrossBuildText.parse(text)`. Nothing changes unless you use the new action. (#100)

## [1.16.0] - 2026-11-06

### Added

- **AArch64 struct-offset and register-field wildcards (opt-in).** Two new checkboxes in the operand-type dialog on AArch64 databases, also available to scripts as `SigMakerConfig(wildcard_struct_offsets=True)` and `wildcard_register_fields=True`. Struct offsets wildcard only the bytes holding `MOV`/`MOVK` immediates and non-SP `LDR`/`STR`/`LDP`/`STP` offsets, so signatures survive struct layout changes between builds; small literals like `MOV W1, #7` are masked too. Register fields wildcard only the bytes holding register numbers, a tighter alternative to "General Register" (which masks 3 of 4 bytes). Both are off by default; existing signatures are unchanged. (#97)

## [1.15.1] - 2026-10-28

### Fixed

- **`hcli plugin install SigMaker` works on IDA 9.5.** The plugin manifest's `idaVersions` list skipped 9.5, so hcli refused to resolve any SigMaker version for it. 9.5 is now declared alongside 9.0 through 9.4 and 10.0.

## [1.15.0] - 2026-09-19

### Added

- **Right-click actions in the pseudocode view.** With one or more decompiler lines selected, "SigMaker: signature for selection" builds a signature over exactly the bytes those lines cover and reports whether it is unique. With nothing selected, "SigMaker: xref + shortest unique signature for function" prints both the shortest unique signature inside the function body and the shortest xref signatures into it. Both actions skip the dialog and reuse whatever settings you last picked in it, defaulting to the dialog's own defaults (IDA format, wildcard operands, wildcard optimized). Installs without the decompiler are unaffected: the actions never attach.

### Fixed

- **No more Ctrl-Alt-S shortcut conflict.** The plugin's `wanted_hotkey` already binds Ctrl-Alt-S to the Edit/Plugins/Signature Maker (py) entry; the `pysigmaker:show` action no longer binds it a second time, which IDA reported as a conflict and resolved by disabling one of the two. The action and its right-click "SigMaker" entry are unchanged.

## [1.14.3] - 2026-08-13

### Added

- **Windows ARM64 wheels now ship on PyPI.** The cibuildwheel matrix gained a native `windows-11-arm` build that produces `win_arm64` wheels for CPython 3.11-3.14 alongside the existing Intel matrix.

## [1.14.2] - 2026-07-21

### Fixed

- **PyPI metadata now uses a standards-compliant short summary.** The detailed project description remains in the README while the package summary stays within PyPI's 512-character limit, allowing the source distribution and the full CPython 3.10-3.14 wheel matrix to publish.

## [1.14.1] - 2026-07-21

### Fixed

- **Architecture-aware operand wildcarding now covers ARMv7, AArch64, MIPS, and MIPSEL in addition to ARMv6-M Thumb.** Address-bearing operands are masked according to each processor's encoding rules, while stable immediates remain exact. Deterministic object fixtures and IDA integration tests cover the supported instruction families.
- **XREF display and logging remain stable under the expanded coverage tests.** XREF output copies the ranked signature it displays, and logging setup installs the active handler instead of reusing a closed handler.
- **Empty signature defaults and SIMD debug logging are correct.** Default format selection now produces the expected signature representation, and debug logging uses the intended formatting arguments.

### Changed

- **The pure-Python CI coverage floor is now 90%.** Unit and real-binary integration coverage are combined in both supported IDA test images, with a Codecov badge exposing the primary report.

## [1.14.0] - 2026-07-18

### Changed

- **Direct Xref generation starts immediately and remains cancelable.** SigMaker no longer walks every Xref to pre-count it before generating the first signature. One visible progress dialog stays active throughout the action, and cancellation is polled before enumeration and between candidates.
- **One Xref action reuses its SIMD search buffer.** Database-wide generation loads the searchable bytes once; segment-scoped generation reuses one buffer per containing segment. Candidate signatures still retain their existing uniqueness scope, ordering, cancellation behavior, and no-SIMD fallback. ([#82](https://github.com/mahmoudimus/ida-sigmaker/issues/82))

### Fixed

- **Stale optional SIMD wheels no longer crash SigMaker.** SigMaker validates the extension's callable API before using it. Incompatible wheels fall back to the existing Python implementation and show HCLI and IDA-Python update commands, while compatible installed wheels continue to enable SIMD automatically. ([#79](https://github.com/mahmoudimus/ida-sigmaker/issues/79))

## [1.13.0] - 2026-07-16

### Added

- **Python 3.14 wheels are included in the existing Linux, Windows, and macOS release matrix.** Installing from PyPI on CPython 3.14 receives the same optional native SIMD search speedups as other supported Python versions.
- **SigMaker releases are installable through Hex-Rays HCLI.** The release source archive contains the HCLI manifest and plugin entry point, while HCLI installs the matching `sigmaker==1.13.0` wheel automatically so managed installations receive the SIMD extension without a separate `pip install`.

### Fixed

- **PyPI builds now run only for published releases.** Ordinary successful tests on `main` no longer launch an untagged wheel build, and the HCLI manifest version and exact PyPI dependency pin are synchronized from `sigmaker.__version__` during release preparation.

[Unreleased]: https://github.com/mahmoudimus/ida-sigmaker/compare/v1.17.2...HEAD
[1.17.2]: https://github.com/mahmoudimus/ida-sigmaker/compare/v1.17.1...v1.17.2
[1.17.1]: https://github.com/mahmoudimus/ida-sigmaker/compare/v1.17.0...v1.17.1
[1.17.0]: https://github.com/mahmoudimus/ida-sigmaker/compare/v1.16.0...v1.17.0
[1.16.0]: https://github.com/mahmoudimus/ida-sigmaker/compare/v1.15.1...v1.16.0
[1.15.1]: https://github.com/mahmoudimus/ida-sigmaker/compare/v1.15.0...v1.15.1
[1.15.0]: https://github.com/mahmoudimus/ida-sigmaker/compare/v1.14.3...v1.15.0
[1.14.3]: https://github.com/mahmoudimus/ida-sigmaker/compare/v1.14.2...v1.14.3
[1.14.2]: https://github.com/mahmoudimus/ida-sigmaker/compare/v1.14.1...v1.14.2
[1.14.1]: https://github.com/mahmoudimus/ida-sigmaker/compare/v1.14.0...v1.14.1
[1.14.0]: https://github.com/mahmoudimus/ida-sigmaker/compare/v1.13.0...v1.14.0
[1.13.0]: https://github.com/mahmoudimus/ida-sigmaker/compare/v1.12.0...v1.13.0

## [1.12.0] - 2026-07-16

### Added

- **Batch signature search API** supports several named or unnamed signatures at once, using one `foo = "48 8B ?? ??"`, `foo := 48 8B ?? ??`, or plain signature per non-empty line. The batch parser does not infer C declarations or join entries across multiple lines. Each pattern is normalized and searched independently; invalid patterns are reported per entry instead of aborting the whole batch.
- **Batch result formatting** supports text, CSV, and JSON. Results include normalized signatures, status, match counts, absolute EAs, RVAs relative to the imagebase, lazily resolved file offsets, and per-entry errors.
- **Batch search formatters are extensible.** Power users can register custom renderers with `@BatchSearchFormatter.register("name", suffixes=(...))`, then use `results.format("name")` or export to a registered suffix. Duplicate names and suffixes are rejected atomically unless the registration explicitly passes `override=True`.
- **Search results now expose structured metadata.** `SearchResults` keeps the existing `matches` and `signature_str` fields while adding raw pattern, name/source-line context, status/error helpers, and lazy file-offset lookup. `Match` supports f-string fields like `ea`, `rva`, and `fileoffset`. Batch search uses the same result type per pattern.
- **Batch search loads and reuses one copied segment buffer** when SIMD speedups are available or a no-SIMD batch contains nibble wildcard patterns, so a batch does not reload the database for every in-memory pattern.
- **Nibble wildcard search works without SIMD speedups.** The fallback uses the longest exact-byte run as a C-speed anchor and verifies the remaining nibble masks in Python while preserving scope, address mapping, cancellation, and uniqueness early exit. Patterns still require at least one exact byte; common anchors remain slower than the optional SIMD scanner. ([#59](https://github.com/mahmoudimus/ida-sigmaker/issues/59))

### Changed

- **Signature search input parsing is explicit.** Spaced byte tokens, full-byte and nibble wildcards, escaped bytes, repeated `0xHH` bytes, and existing mask forms remain supported. Compact fixed-pair patterns such as `488B??9090` are split into `HH`, `??`, `H?`, or `?H` cells. Single nibbles, odd-length or hybrid glued input, unsupported separators, declaration text, and other malformed input are rejected instead of being guessed or converted to wildcards.
- **File offsets are resolved only when output requests them.** Batch search performs no `get_fileregion_offset` calls. Text output resolves previewed hits, while CSV, JSON, and custom formatters resolve and cache the hits they emit.

### Fixed

- **Batch search now honors segment scope and cancellation.** A scoped batch uses the same containing-segment policy as ordinary search. Canceling an IDA or SIMD batch scan raises `UserCanceledError` instead of returning partial hits as a successful result; existing direct `find_all()` callers retain their partial-result behavior.
- **Embedded search no longer depends on IDA's GUI event loop.** `SignatureSearcher` and batch search automatically retain IDA wait-box progress and cancellation when `idaapi.is_idaq()` reports the graphical host, while idalib and hosts without that API use headless services. The interactive plugin installs IDA services explicitly while handling an action, and embedders can inject their own context-local services with `UIServices.use(...)`.
- **Native search rejects non-advancing backend results.** If IDA or a test double returns the same or an earlier address repeatedly, search now raises instead of appending matches without bound.
- **SIMD search no longer matches across address gaps.** Direct and batch search, ordinary uniqueness checks, and shortest-function signature generation reject synthetic matches across non-contiguous IDA segments. Adjacent segments remain one searchable range when their buffer offsets and IDA addresses are both contiguous.

### Documentation

- README now documents the batch search workflow, accepted input forms, export formats, batch search API, and custom formatter registration. A C-style formatter example lives in `examples/batch_search_c_formatter.py`.

[1.12.0]: https://github.com/mahmoudimus/ida-sigmaker/compare/v1.11.0...v1.12.0

## [1.11.0] - 2026-07-05

### Added

- **Opt-in "Limit uniqueness and search to the containing segment".** A new checkbox scopes both signature creation and the "Search for a signature" action to a single segment (the segment containing the anchor for creation, the segment under the cursor for search) instead of the whole database. This lets you sign functions that are duplicated across segments, for example a boot section and a main section, where no whole-database-unique signature exists, and then search for that signature within the same segment. Off by default, so existing behavior is unchanged. ([#64](https://github.com/mahmoudimus/ida-sigmaker/issues/64), [#67](https://github.com/mahmoudimus/ida-sigmaker/pull/67), [#70](https://github.com/mahmoudimus/ida-sigmaker/pull/70))

### Fixed

- **Signature search reports the correct address across non-contiguous segments.** The SIMD search mapped a match's buffer offset to `min_ea + offset`, which is wrong once segments are not contiguous: an extra binary loaded at a distant address such as `0x1F78000` was reported around `0x570000`. Matches now map back to their real address through a recorded segment map. Making signatures was never affected (it uses the function address, not the scan buffer). ([#68](https://github.com/mahmoudimus/ida-sigmaker/issues/68), [#69](https://github.com/mahmoudimus/ida-sigmaker/pull/69))

[1.11.0]: https://github.com/mahmoudimus/ida-sigmaker/compare/v1.10.0...v1.11.0

## [1.10.0] - 2026-07-03

### Fixed

- **ARM Thumb operands are now wildcarded.** Operand wildcarding sized the mask only for 4- and 8-byte instructions, so every 16-bit Thumb-1 instruction got a wildcard length of 0 and was left fully literal (a PC-relative literal load like `LDR R5, off_X` kept its build-varying offset byte). 2-byte Thumb now wildcards the offset while keeping the opcode byte. ([#61](https://github.com/mahmoudimus/ida-sigmaker/issues/61), [#62](https://github.com/mahmoudimus/ida-sigmaker/pull/62))
- **ARM/Thumb branch and `ADRP` offsets that reach the high byte are fully masked.** Thumb-2 `BL`/`BLX`, long `B`, and AArch64 `ADRP` place offset bits in the high opcode byte; masking only the low bytes left those bits literal, so a signature could miss other builds (the reporter saw an offset nibble change from `FF` to `F8`). These instructions now wildcard the whole instruction. ([#61](https://github.com/mahmoudimus/ida-sigmaker/issues/61), [#65](https://github.com/mahmoudimus/ida-sigmaker/pull/65))

### Changed

- **ARM operand wildcarding is address-aware and driven by the operand dialog.** The default now wildcards only address-bearing operands (memory references, displacements, immediates, and branch targets), refined by IDA's offset flag so real addresses (`ADRP #x@PAGE`, `LDR #x@PAGEOFF`) are masked while bare constants (`#0x40`) and stack slots (`[SP,#var]`) stay exact. For targets where registers move between builds, enable "General Register" and/or "Register list" in the "Configure operand wildcarding" dialog. ([#65](https://github.com/mahmoudimus/ida-sigmaker/pull/65))

[1.10.0]: https://github.com/mahmoudimus/ida-sigmaker/compare/v1.9.2...v1.10.0

## [1.9.2] - 2026-06-19

### Fixed

- **Canceling XREF signature generation now stops the XREF loop and keeps completed results.** If Cancel fired while one per-xref signature was being generated, `UserCanceledError` was caught as a generic per-candidate failure and the loop moved on to the next xref. XREF generation now stops immediately and prints the complete xref signatures found so far. This does not touch the SIMD speedup paths. ([#55](https://github.com/mahmoudimus/ida-sigmaker/issues/55), [#56](https://github.com/mahmoudimus/ida-sigmaker/pull/56))

[1.9.2]: https://github.com/mahmoudimus/ida-sigmaker/compare/v1.9.1...v1.9.2

## [1.9.1] - 2026-05-30

### Added

- **Signature output now labels addresses with the containing function name.** `GeneratedSignature.display`, `XrefGeneratedSignature.display`, and the function-signature action append ` (funcname)` to printed addresses when the address lies in a named function, falling back to the bare address otherwise. The address is always kept, so distinct anchors in the same function stay distinguishable. ([#47](https://github.com/mahmoudimus/ida-sigmaker/pull/47))

[1.9.1]: https://github.com/mahmoudimus/ida-sigmaker/compare/v1.9.0...v1.9.1

## [1.9.0] - 2026-05-30

### Changed

- **`Find shortest unique signature for current function` worst case drops from ~12 s to ~1 s on large databases.** Profiling on 200 MB+ modules found the remaining cost was not the index or the refinement kernel but two leftovers, both now fixed: the seed-candidate map ran in a pure-Python loop over the whole seed bucket, and patterns whose seedable prefix was all wildcards fell back to a full-buffer scan. ([#45](https://github.com/mahmoudimus/ida-sigmaker/pull/45))

### Internal

- New `seed_offsets` Cython kernel maps a seed bucket to the candidate start array (the `p - s` shift, the fit guard, the n-1 boundary) under `nogil`, the same pattern as `refine_offsets`. This was the last `O(C0)` loop left in Python; moving it to C cut the worst observed function search from ~12 s to ~1 s. ([#45](https://github.com/mahmoudimus/ida-sigmaker/pull/45))
- Seeding is deferred for all-wildcard prefixes instead of running an `O(N)` masked scan when no exact byte is available to key the index. ([#45](https://github.com/mahmoudimus/ida-sigmaker/pull/45))
- Adversarial refinement microbenchmark (`tests/perf/adversarial_refine.py`, with a `--check` regression guard) plus cross-check tests pinning the Cython kernels to their Python fallbacks. Block refinement and sorted-bucket spaced-seed intersection were measured and shelved. ([#45](https://github.com/mahmoudimus/ida-sigmaker/pull/45))
- Signatures produced are byte-identical to 1.8.0; only the speed of finding them changed. ([#45](https://github.com/mahmoudimus/ida-sigmaker/pull/45))

### Documentation

- `ALGORITHM.md` gains a table of contents, a "Rejected optimizations" section explaining why the two upgrades above were shelved, and notes on the `seed_offsets` kernel and deferred seeding. ([#45](https://github.com/mahmoudimus/ida-sigmaker/pull/45))

[1.9.0]: https://github.com/mahmoudimus/ida-sigmaker/compare/v1.8.0...v1.9.0

## [1.8.0] - 2026-05-29

### Changed

- **`Find shortest unique signature for current function` is faster again on large databases, and the gap widens as the database grows.** The per-starting-point seed scan is replaced by a two-byte position index built once per search, so each starting point is seeded from the rarest byte run in its pattern in time proportional to that run's frequency, not the database size. About 2.48x over 1.7.3 on a 16 MB module. ([#35](https://github.com/mahmoudimus/ida-sigmaker/pull/35))
- **The seed is now chosen from the most selective run, one byte or two.** A single rare byte can be more selective than a common two-byte pair, so the search picks whichever run has the smallest index bucket. ([#36](https://github.com/mahmoudimus/ida-sigmaker/pull/36))

### Internal

- Two-byte bucket position index built in the Cython `_speedups` extension as a `nogil` counting sort; one-byte buckets telescope from it for free (a range view, no second index). ([#35](https://github.com/mahmoudimus/ida-sigmaker/pull/35), [#36](https://github.com/mahmoudimus/ida-sigmaker/pull/36))
- Per-byte candidate refinement moved into the Cython extension (`refine_offsets`): in-place `nogil` compaction over a typed uint32 buffer with zero per-call allocation. Refinement on the largest function of a 16 MB module dropped from ~14 s to ~0.28 s; that function's total search fell from ~24 s to ~15.6 s. ([#36](https://github.com/mahmoudimus/ida-sigmaker/pull/36))
- `_ByteIndex` is a frozen slots dataclass; the runtime array module is aliased as `py_stdlib_arr_mod` to keep it distinct from the cimported C-level API. ([#36](https://github.com/mahmoudimus/ida-sigmaker/pull/36))
- Signatures produced are byte-identical to 1.7.3; only the speed of finding them changed. ([#36](https://github.com/mahmoudimus/ida-sigmaker/pull/36))

### Documentation

- New [`ALGORITHM.md`](./ALGORITHM.md) deriving the match-set math, the counting-sort index, the selectivity proof, and what is novel about the approach. README gains a table of contents, a Performance section with benchmarks, and a library stability contract for downstream embedders. ([#36](https://github.com/mahmoudimus/ida-sigmaker/pull/36))

[1.8.0]: https://github.com/mahmoudimus/ida-sigmaker/compare/v1.7.3...v1.8.0

## [1.7.3] - 2026-05-28

### Changed

- **`Find shortest unique signature for current function` is dramatically faster on large databases.** The search now scans the database once per starting point to seed a set of candidate match offsets, then refines that set in memory as the signature grows, instead of re-scanning the whole database on every byte. A function that previously took minutes now finishes in seconds. ([#33](https://github.com/mahmoudimus/ida-sigmaker/pull/33))
- **The live `Matches:` count is back, and exact.** Candidate refinement tracks the surviving match count for free at every step, so the `Create unique signature` wait box shows the real count again and the function-search wait box shows an exact inner count instead of the temporary `2+` placeholder. ([#27](https://github.com/mahmoudimus/ida-sigmaker/issues/27), [#33](https://github.com/mahmoudimus/ida-sigmaker/pull/33))

### Fixed

- **The `Start Profiling` / `Stop Profiling` menu items now appear.** They were attached at plugin init, before IDA builds its menus, so they silently never showed. They are now attached through the disassembly right-click popup, grouped with the main action under a `SigMaker` submenu. ([#33](https://github.com/mahmoudimus/ida-sigmaker/pull/33))

### Internal

- New `SignatureSearcher.find_all_offsets` (seed scan returning raw buffer offsets) and `_refine_offsets` (in-memory candidate refinement). Uniqueness checks below `MIN_USEFUL_SIG_BYTES` use a cheap early-bail probe so the enumerating seed scan is deferred until the pattern is long enough to be selective. ([#33](https://github.com/mahmoudimus/ida-sigmaker/pull/33))
- Cancellation polling in the scan loops is throttled (every 65536 matches) so `idaapi.user_cancelled()`, which pumps the UI event loop, does not dominate a scan over a common pattern. ([#33](https://github.com/mahmoudimus/ida-sigmaker/pull/33))
- Signatures produced are byte-identical to 1.7.2; the change is purely how quickly they are found and that exact match counts are restored. ([#33](https://github.com/mahmoudimus/ida-sigmaker/pull/33))

[1.7.3]: https://github.com/mahmoudimus/ida-sigmaker/compare/v1.7.2...v1.7.3

## [1.7.2] - 2026-05-28

### Added

- **Live wait-box progress** for the `Create unique signature` and `Find shortest unique signature for current function` actions. The wait box updates as the search runs: current signature length and elapsed time for both, plus function bounds, current anchor, inner-search bounds, best size, and candidate count for the function search. ([#27](https://github.com/mahmoudimus/ida-sigmaker/issues/27), [#30](https://github.com/mahmoudimus/ida-sigmaker/pull/30))
- **Self-describing wait boxes.** Every action's wait box now leads with the action name and a one-line explanation of what it is doing, so a screenshot always identifies which action produced it. ([#30](https://github.com/mahmoudimus/ida-sigmaker/pull/30))
- **`start_profiling` / `stop_profiling` helpers**, exposed as `Edit/Plugins` menu actions, for capturing a cProfile dump of a slow run from inside IDA. ([#30](https://github.com/mahmoudimus/ida-sigmaker/pull/30))

### Changed

- **`Find shortest unique signature for current function` is dramatically faster.** Uniqueness checks now stop at the second match instead of enumerating every match in the database, and the segment buffer is loaded once per search instead of once per growth step. A function search that previously took minutes on a large database now completes in seconds. ([#31](https://github.com/mahmoudimus/ida-sigmaker/pull/31))
- **Wait-box refresh throttle default is now 1 second** (previously 100 ms), so the box does not repaint faster than it can be read. ([#27](https://github.com/mahmoudimus/ida-sigmaker/issues/27), [#30](https://github.com/mahmoudimus/ida-sigmaker/pull/30))

### Removed

- **The live `Matches:` count is temporarily removed from the `Create unique signature` wait box.** Counting every match on every growth step was the search's bottleneck; the wait box still shows the growing length and elapsed time. A future release restores an exact count cheaply via incremental candidate refinement. ([#27](https://github.com/mahmoudimus/ida-sigmaker/issues/27), [#30](https://github.com/mahmoudimus/ida-sigmaker/pull/30))

### Internal

- `MinimalFunctionSignatureGenerator` decodes each function instruction once up front and grows anchors over the cached data, instead of re-decoding per anchor. ([#31](https://github.com/mahmoudimus/ida-sigmaker/pull/31))
- `SignatureSearcher.is_unique` stops at the second match; `count_matches` still enumerates fully for callers that need the exact count (such as partial-on-cancel). ([#31](https://github.com/mahmoudimus/ida-sigmaker/pull/31))
- The compiled `_speedups` SIMD extension now loads from a sibling directory when the package-level import resolves to a namespace package without a matching compiled build (dev and symlink layouts). ([#31](https://github.com/mahmoudimus/ida-sigmaker/pull/31))

[1.7.2]: https://github.com/mahmoudimus/ida-sigmaker/compare/v1.7.1...v1.7.2

## [1.7.1] - 2026-05-27

### Added

- **New `Find shortest unique signature for current function` action** on the main form. Iterates every instruction in the containing function as a possible start point, growing a signature from each (bounded by function end and by the current best candidate's size), and returns the smallest unique result with the fewest wildcards. Output annotates the address with an offset into the function so you can see exactly where the unique sequence sits. ([#17](https://github.com/mahmoudimus/ida-sigmaker/issues/17), [#26](https://github.com/mahmoudimus/ida-sigmaker/pull/26))
- **Automatic xref fallback for the new action.** If no unique signature exists anywhere in the function body (e.g., the function is a small thunk identical to many others), the action falls back to generating signatures rooted at each code xref into the function and picks the best. Output reads `Xref signature into 0x... (from 0x...):`. ([#17](https://github.com/mahmoudimus/ida-sigmaker/issues/17), [#26](https://github.com/mahmoudimus/ida-sigmaker/pull/26))

### Changed

- **`WildcardPolicy.for_x86()` no longer wildcards `o_imm` immediates.** An immediate like the `0x13371338` in `mov rcx, 0x13371338` is a literal value baked into the instruction encoding; it does not shift between binary builds, so wildcarding it only removed bytes that would have made the signature unique. Memory addresses (`o_mem`), jump/call targets (`o_far`, `o_near`), and architecture-specific register operands still get wildcarded. This is a strict improvement to every action with `wildcard_operands=True`, including the existing `Create unique signature` and `Find shortest XREF signature` actions. ([#26](https://github.com/mahmoudimus/ida-sigmaker/pull/26))
- **`GeneratedSignature.__lt__` now ranks by `(size, wildcards)` ascending** instead of just size. Same-length signatures with fewer wildcards rank first. The existing `Find shortest XREF signature` action picks this up for free, picking more specific candidates as the "best" result. ([#26](https://github.com/mahmoudimus/ida-sigmaker/pull/26))
- **README acknowledgements** clarified to better reflect the historical relationship between this plugin and the broader SigMaker ecosystem.

### Internal

- New `MinimalFunctionSignatureGenerator` class implements the function-wide search with monotonic best-size pruning and an ideal-candidate early exit (size <= 5 bytes and zero wildcards stops the outer loop).
- New `Action.FIND_FUNCTION_SIG = 4` enum value for the new form action.
- Integration test coverage exercises both the function-search end to end and the x86 immediate preservation against the compiled test binary.

[1.7.1]: https://github.com/mahmoudimus/ida-sigmaker/compare/v1.7.0...v1.7.1

## [1.7.0] - 2026-05-27

### Added

- **Wait-box cancel for long signature generation.** A non-blocking wait box now appears while sigmaker is searching, with a Cancel button you can click at any time to stop the search cleanly. Replaces the previous default of recurring "Continue?" modal popups. Canceling produces a clean `Operation canceled by user` message in the output log, with no traceback. ([#18](https://github.com/mahmoudimus/ida-sigmaker/issues/18), [#24](https://github.com/mahmoudimus/ida-sigmaker/pull/24))
- **Opt-in `Enable continue prompt` checkbox** on the main form. Ticking it restores the previous periodic prompt behavior for anyone who prefers it. Off by default. ([#24](https://github.com/mahmoudimus/ida-sigmaker/pull/24))
- **Opt-in `Prompt interval` field** in the "Other options..." dialog. Sets how many seconds to wait before the first periodic prompt fires; `-1` disables the prompt entirely. Default `-1`. ([#24](https://github.com/mahmoudimus/ida-sigmaker/pull/24))
- **Opt-in `Output partial signature on cancel` checkbox** on the main form. When ticked, canceling a unique-signature search emits the partial signature with a match count instead of nothing. Off by default; output goes to the console only (no clipboard write) so an accidental cancel cannot clobber the clipboard. ([#22](https://github.com/mahmoudimus/ida-sigmaker/issues/22), [#25](https://github.com/mahmoudimus/ida-sigmaker/pull/25))

### Changed

- **Default cancel UX.** Out of the box, a sigmaker search now shows a wait box with a Cancel button instead of firing periodic "Continue?" popups. The popup behavior is preserved as the new opt-in described above. ([#18](https://github.com/mahmoudimus/ida-sigmaker/issues/18), [#24](https://github.com/mahmoudimus/ida-sigmaker/pull/24))

### Fixed

- **Canceling a unique-signature search no longer misreports as "Signature not unique".** `InstructionWalker` now raises a proper `UserCanceledError` on cancel rather than swallowing it as `StopIteration`, which the generators were treating as "ran out of instructions". The user now sees `Operation canceled by user`, not a confusing error. ([#18](https://github.com/mahmoudimus/ida-sigmaker/issues/18), [#24](https://github.com/mahmoudimus/ida-sigmaker/pull/24))
- **Wait-box Cancel button now actually cancels.** `CheckContinuePrompt.should_cancel` now polls `idaapi_user_canceled()` so the wait-box Cancel propagates through the progress reporter regardless of whether the periodic prompts are enabled. Previously the button was effectively a no-op unless the modal popup was the one being dismissed. ([#18](https://github.com/mahmoudimus/ida-sigmaker/issues/18), [#24](https://github.com/mahmoudimus/ida-sigmaker/pull/24))
- **User-facing cancel message now matches the rest of the codebase.** The output line on cancel is `Operation canceled by user` (US English), aligning with the spelling used everywhere else in the plugin.
- **Partial-on-cancel match count no longer reports `0`.** When the user clicks Cancel mid-search, the internal match-counting also bails (it polls the same cancel flag), and would return a partial count of `0`. The generator now preserves the most recently completed iteration's count instead, so users see e.g. `Partial signature (NOT unique, 3 matches)` rather than `0 matches` or `match count unavailable`. ([#22](https://github.com/mahmoudimus/ida-sigmaker/issues/22), [#25](https://github.com/mahmoudimus/ida-sigmaker/pull/25))

### Internal

- New `Action` IntEnum replaces the bare `0/1/2/3` magic numbers in `SigMakerPlugin.run`'s dispatch.
- New `GenerationStatus` enum and `GenerationPolicy` dataclass formalize the opt-in vocabulary for partial-on-cancel.
- `GeneratedSignature` now carries `status` and `match_count` fields.
- `SignatureSearcher.count_matches` exposes the per-iteration database scan count that `is_unique` was already computing and discarding.
- `InstructionWalker.end_ea` default is resolved lazily via `default_factory` so runtime patches of `idaapi.BADADDR` take effect (testability fix).

[1.7.0]: https://github.com/mahmoudimus/ida-sigmaker/compare/v1.6.0...v1.7.0
