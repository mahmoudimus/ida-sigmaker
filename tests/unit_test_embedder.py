"""Run the standalone plugin and an engine-only copy in isolated host modules."""

import ast
import builtins
import contextlib
import dataclasses
import functools
import importlib.machinery
import inspect
import os
from pathlib import Path
import symtable
import sys
import tempfile
import types
import unittest
from unittest.mock import MagicMock, patch

from tools.build_standalone import build_engine, build_standalone


@functools.cache
def artifact_source(engine=False):
    """CI exercises the file it publishes. Local runs build from the checkout."""
    artifact = os.environ.get("SIGMAKER_ENGINE" if engine else "SIGMAKER_STANDALONE")
    if artifact:
        return Path(artifact).read_bytes().decode("utf-8")
    return build_engine() if engine else build_standalone()


@contextlib.contextmanager
def embedded(kind="plugin", *, probe=False, speedups_root=None):
    source = artifact_source(kind == "engine")
    if kind == "stripped":
        source, marker, _ = source.partition("class Profiler:")
        assert marker, "Update the engine-only boundary"
    module = types.ModuleType("embedded_sigmaker")
    module.__file__ = str(Path(__file__).with_name("embedded_sigmaker.py"))
    api = MagicMock(Form=object, plugin_t=object, UI_Hooks=object, BADADDR=-1)
    if kind == "engine":
        del api.Form, api.plugin_t, api.UI_Hooks
    if probe is None:
        del api.is_idaq
        del api.warning
    elif isinstance(probe, Exception):
        api.is_idaq.side_effect = probe
    else:
        api.is_idaq.return_value = probe
    api.is_code.return_value = False
    api.get_bytes.return_value = b"\xaa\xbb"
    api.get_imagebase.return_value = 0
    api.inf_get_min_ea.return_value = 0
    api.inf_get_max_ea.return_value = 32
    api.bin_search.side_effect = [(4, 0), (-1, 0)]
    api.xrefblk_t.return_value.first_to.return_value = False
    modules = {
        module.__name__: module,
        "idaapi": api,
        "ida_registry": None,
        "idc": None,
        "ida_allins": None,
        "sigmaker._speedups": None,
    }
    imports = set()

    def record(name, *args, **kwargs):
        imports.add(name.partition(".")[0])
        return builtins.__import__(name, *args, **kwargs)

    module.__builtins__ = dict(vars(builtins), __import__=record)
    with contextlib.ExitStack() as stack:
        stack.enter_context(patch.dict(sys.modules, modules))
        if kind == "engine":
            spec = None
            if speedups_root:
                spec = types.SimpleNamespace(submodule_search_locations=[speedups_root])
            stack.enter_context(patch("importlib.util.find_spec", return_value=spec))
        effects = [
            stack.enter_context(patch(target))
            for target in (
                "builtins.open",
                "io.open",
                "threading.Thread.start",
                "subprocess.Popen",
                "os.replace",
                "tempfile.mkdtemp",
            )
        ]
        exec(compile(source, module.__file__, "exec"), vars(module))
        project_hooks = {}
        for name in (
            "_ProjectPage",
            "_project_resolution_steps",
            "_ProjectScan",
            "_project_worker_types",
        ):
            if hasattr(module, name):
                project_hooks[name] = stack.enter_context(patch.object(module, name))
        yield module
        for name, hook in project_hooks.items():
            if hook.mock_calls:
                raise AssertionError(f"Library calls activated {name}")
        forbidden = {
            "PyQt5",
            "PySide6",
            "ida_taskr",
            "ida_idp",
            "ida_netnode",
            "idapro",
            "ida_loader",
            "subprocess",
        }
        if imports & forbidden:
            raise AssertionError(f"Unexpected host imports: {imports & forbidden}")
        for effect in effects:
            effect.assert_not_called()
        if probe is not None:
            api.warning.assert_not_called()
        for name in (
            "reg_read_string",
            "reg_write_string",
            "user_cancelled",
            "show_wait_box",
            "hide_wait_box",
            "replace_wait_box",
            "register_action",
            "register_timer",
            "attach_action_to_menu",
            "netnode",
        ):
            getattr(api, name).assert_not_called()


class EmbedderTests(unittest.TestCase):
    def test_artifacts_are_reproducible(self):
        for engine, build in ((False, build_standalone), (True, build_engine)):
            with self.subTest(build=build.__name__):
                self.assertEqual(artifact_source(engine), build())

    def test_engine_boundary(self):
        source = artifact_source(True)
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                self.assertEqual(node.level, 0)
                names = [node.module]
            else:
                continue
            for name in names:
                self.assertIn(name.split(".")[0], sys.stdlib_module_names | {"idaapi"})

        # Catch dependencies left behind in rarely exercised function bodies.
        tables = [symtable.symtable(source, "sigmaker_engine.py", "exec")]
        references = set()
        while tables:
            table = tables.pop()
            tables.extend(table.get_children())
            references.update(
                sym.get_name() for sym in table.get_symbols()
                if sym.is_referenced() and sym.is_global()
            )
        with embedded("engine", probe=True) as sm:
            self.assertFalse(references - vars(sm).keys() - vars(builtins).keys())
            self.assertFalse([name for name in vars(sm) if "project" in name.lower()])
            for name in ("Clipboard", "ProgressDialog", "RegistrySettingsStore", "PLUGIN_ENTRY"):
                self.assertFalse(hasattr(sm, name), name)
            self.assertEqual(sm.UIServices.current(), sm.UIServices())
            with sm.UIServices.current().progress("search"):
                self.assertFalse(sm.UIServices.current().cancel_requested())

    def test_public_api(self):
        required = set("""Signature SignatureByte SignatureType Match SigMakerConfig
            GenerationPolicy GenerationStatus WildcardPolicy OperandProcessor
            InstructionProcessor SignatureMaker GeneratedSignature XrefGeneratedSignature
            XrefFinder SignatureParser SignatureSearcher SearchResults SigText
            SignatureFormatter IdaFormatter X64DbgFormatter MaskedBytesFormatter
            ByteArrayBitmaskFormatter ProgressReporter Unexpected UserCanceledError
            SIMD_SPEEDUP_AVAILABLE UIServices CrossBuildVerdict CrossBuildSlot
            CrossBuildMerge CrossBuildText CrossBuildSignature CrossBuildSignatureMaker
            BatchSignatureSearcher start_profiling stop_profiling""".split())
        with embedded("engine") as engine:
            self.assertFalse(required - set(engine.__all__))
            with embedded() as plugin:
                for name in engine.__all__:
                    with self.subTest(name=name):
                        value = getattr(engine, name)
                        other = getattr(plugin, name)
                        if inspect.isfunction(value):
                            self.assertEqual(inspect.signature(value), inspect.signature(other))

    def test_engine_walker_cancellation(self):
        with embedded("engine", probe=True) as sm:
            sm.idaapi.user_cancelled.return_value = True
            sm.idaapi.decode_insn.return_value = 1
            walker = sm.InstructionWalker(4, 6)
            self.assertEqual(next(walker)[0], 4)
            with sm.UIServices.use(sm.UIServices(cancel_requested=lambda: True)):
                with self.assertRaises(sm.UserCanceledError):
                    next(walker)
            sm.idaapi.decode_insn.assert_called_once()
            sm.idaapi.user_cancelled.assert_not_called()

    def test_engine_minimal_host(self):
        api = types.ModuleType("idaapi")
        api.BADADDR = -1
        api.insn_t = object
        operands = "void reg mem phrase displ imm far near".split()
        operands.extend(f"idpspec{i}" for i in range(6))
        for value, name in enumerate(operands):
            setattr(api, "o_" + name, value)
        module = types.ModuleType("minimal_engine")
        module.__file__ = __file__
        with patch.dict(sys.modules, {"idaapi": api, module.__name__: module}), patch(
            "importlib.util.find_spec", return_value=None
        ):
            exec(artifact_source(True), vars(module))
            self.assertEqual(module.UIServices.current(), module.UIServices())

    def test_engine_speedups(self):
        native = MagicMock(spec=[
            "Signature", "scan_bytes", "build_byte_index", "seed_offsets",
            "refine_offsets", "filter_offsets_by_search_ranges",
        ])
        native.Signature.return_value.size_bytes = 2
        native.scan_bytes.side_effect = lambda data, sig: bytes(data).find(b"\xab\xcd")
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root) / "_speedups"
            directory.mkdir()
            (directory / ("simd_scan" + importlib.machinery.EXTENSION_SUFFIXES[0])).touch()
            loader = MagicMock()
            loader.create_module.return_value = native
            spec = importlib.machinery.ModuleSpec("simd_scan", loader)
            with patch(
                "importlib.util.spec_from_file_location", return_value=spec
            ), embedded("engine", speedups_root=root) as sm:
                self.assertTrue(sm.SIMD_SPEEDUP_AVAILABLE)
                native.scan_bytes.reset_mock()
                buf = sm.InMemoryBuffer(Path("unused"))
                buf._buffer.extend(b"\x00\xab\xcd")
                hits = sm.SignatureSearcher.find_all("AB CD", buf=buf)
                self.assertEqual(hits, [sm.Match(1)])
                native.scan_bytes.assert_called_once()

    def test_engine_profiling(self):
        with embedded("engine") as sm:
            self.assertIsNone(sm.stop_profiling())
        # Only explicit profiling may write files.
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "test.prof")
            sm.start_profiling()
            self.assertEqual(sm.stop_profiling(path), path)
            self.assertTrue(Path(path).stat().st_size)
            self.assertIn("stop_profiling", Path(path + ".txt").read_text())

    def test_host_services(self):
        for probe in (None, False, RuntimeError("host unavailable"), True):
            with self.subTest(probe=probe), embedded(probe=probe) as sm:
                ui = sm.UIServices
                default = ui.current()
                if probe is True:
                    self.assertIs(default.progress, sm.ProgressDialog)
                else:
                    self.assertEqual(default, ui())
                override = ui(cancel_requested=lambda: True)
                with ui.use(override):
                    self.assertTrue(ui.current().cancel_requested())
                    with self.assertRaises(RuntimeError), ui.use(ui()):
                        self.assertFalse(ui.current().cancel_requested())
                        raise RuntimeError
                    self.assertIs(ui.current(), override)
                self.assertIs(ui.current(), default)

    def test_engine(self):
        for kind in ("plugin", "stripped", "engine"):
            with self.subTest(kind=kind), embedded(kind) as sm:
                self.assertEqual(hasattr(sm, "PLUGIN_ENTRY"), kind == "plugin")
                self.assertFalse(sm.SIMD_SPEEDUP_AVAILABLE)
                self.check_config(sm)
                self.check_signatures(sm, kind)
                self.check_search(sm)
                builds = sm.CrossBuildText.parse("C0035FD6\n---\nC0035FD6")
                merged = sm.CrossBuildMerge.aarch64(builds[0], builds[1:])
                self.assertEqual(format(merged.signature(), "ida"), "C0 03 5F D6")

    def check_config(self, sm):
        expected = """output_format wildcard_operands continue_outside_of_function
            wildcard_optimized enable_continue_prompt ask_longer_signature print_top_x
            max_single_signature_length max_xref_signature_length prompt_interval
            output_partial_on_cancel scope_to_segment wildcard_struct_offsets
            wildcard_register_fields""".split()
        fields = dataclasses.fields(sm.SigMakerConfig)
        self.assertEqual([f.name for f in fields[: len(expected)]], expected)
        cfg = sm.SigMakerConfig(sm.SignatureType.IDA, True, False, True)
        self.assertEqual(cfg, sm.SigMakerConfig.quick_defaults())
        self.assertEqual(
            dataclasses.astuple(cfg)[4 : len(expected)],
            (False, True, 5, 100, 250, -1, False, False, False, False),
        )

    def check_signatures(self, sm, kind):
        maker = sm.SignatureMaker()
        cfg = sm.SigMakerConfig.quick_defaults()
        params = inspect.signature(maker.make_signature).parameters
        self.assertEqual(
            list(params), ["ea", "cfg", "end", "progress_reporter", "policy", "buf"]
        )
        self.assertEqual(params["policy"].default, sm.GenerationPolicy.strict())
        for key in ("progress_reporter", "policy", "buf"):
            self.assertEqual(params[key].kind, inspect.Parameter.KEYWORD_ONLY)
        for key in ("progress_reporter", "buf", "end"):
            self.assertIsNone(params[key].default)
        result = maker.make_signature(4, cfg, 6)
        self.assertIsInstance(result, sm.GeneratedSignature)
        self.assertEqual(
            (result.address, result.status, result.match_count),
            (None, sm.GenerationStatus.UNIQUE, None),
        )
        self.assertEqual(format(result.signature, "ida"), "AA BB")
        if kind == "engine":
            result.display(cfg)
            sm.idaapi.msg.assert_called_with("Signature: AA BB\n")
        finder = sm.XrefFinder()
        self.assertEqual(finder.count_code_xrefs_to(4), 0)
        self.assertEqual(list(finder.iter_code_xrefs_to(4)), [])
        self.assertEqual(finder.find_xrefs(4, cfg), sm.XrefGeneratedSignature([]))
        sig = sm.Signature(
            [sm.SignatureByte(0xAA, False), sm.SignatureByte(0xBB, True)]
        )
        self.assertEqual(len(sig), 2)
        for kind, expected in (
            (sm.SignatureType.IDA, "AA ?"),
            (sm.SignatureType.x64Dbg, "AA ??"),
            (sm.SignatureType.Mask, r"\xAA\x00 x?"),
            (sm.SignatureType.BitMask, "0xAA, 0x00 0b01"),
        ):
            self.assertEqual(format(sig, kind.value), expected)

    def check_search(self, sm):
        parsed = sm.SignatureSearcher.from_many(
            'Alpha = AA BB\n'
            r'"模板<T>::operator= \"x\" # // :=" := "CC DD" // comment'
            '\nEE FF'
        )
        self.assertEqual(
            [(s.name, s.input_signature, s.source_line) for s in parsed],
            [
                ("Alpha", "AA BB", 1),
                ('模板<T>::operator= "x" # // :=', "CC DD", 2),
                (None, "EE FF", 3),
            ],
        )
        sm.idaapi.is_uname.assert_not_called()
        sm.idaapi.is_ident_cp.assert_not_called()

        hit = sm.Match(0xAB, rva=10, file_offset=11)
        self.assertEqual(
            f"{hit} {hit:ea} {hit:rva} {hit:fileoffset}", "0xab 0xAB 0xA 0xB"
        )
        text = "Alpha = AA BB"
        batch = sm.BatchSignatureSearcher.from_text(text)
        self.assertTrue(callable(sm.BatchSearchFormatter.register))
        self.assertEqual(batch.input_text, text)
        self.assertEqual(batch.searchers, sm.SignatureSearcher.from_many(text))
        searcher = sm.SignatureSearcher.from_signature(
            "AA BB", name="Alpha", source_line=1
        )
        self.assertEqual(batch.searchers[0], searcher)
        hits = [sm.Match(ea) for ea in (4, 8, 12, 16)]
        scan = [(m.address, 0) for m in hits] + [(sm.idaapi.BADADDR, 0)]
        sm.idaapi.bin_search.side_effect = scan
        self.assertEqual(searcher.search().matches, hits)
        sm.idaapi.bin_search.side_effect = scan
        results = batch.search(buf=None, scope_ea=None)
        self.assertIsInstance(results, sm.BatchSearchResults)
        row = results[0]
        self.assertIsInstance(row, sm.SearchResults)
        self.assertEqual(row.matches, hits)
        self.assertTrue(callable(row.file_offset_for_match))
        for attr in (
            "signature_str",
            "raw_pattern",
            "search_pattern",
            "normalized_signature",
        ):
            self.assertEqual(getattr(row, attr), "AA BB")
        self.assertEqual(str(results), format(results, "text"))
        for style in ("text", "csv", "json"):
            self.assertIn("Alpha", format(results, style))
