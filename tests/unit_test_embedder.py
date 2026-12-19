"""Run the standalone plugin and an engine-only copy in isolated host modules."""

import builtins
import contextlib
import dataclasses
import functools
import inspect
import os
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import MagicMock, patch

from tools.build_standalone import build_standalone


@functools.cache
def standalone_source():
    """CI exercises the file it publishes. Local runs build from the checkout."""
    artifact = os.environ.get("SIGMAKER_STANDALONE")
    return Path(artifact).read_text(encoding="utf-8") if artifact else build_standalone()


@contextlib.contextmanager
def embedded(*, stripped=False, probe=False):
    source = standalone_source()
    if stripped:
        source, marker, _ = source.partition("class Profiler:")
        assert marker, "Update the engine-only boundary"
    module = types.ModuleType("embedded_sigmaker")
    module.__file__ = str(Path(__file__).with_name("embedded_sigmaker.py"))
    api = MagicMock(Form=object, plugin_t=object, UI_Hooks=object, BADADDR=-1)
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
        for stripped in (False, True):
            with self.subTest(stripped=stripped), embedded(stripped=stripped) as sm:
                self.assertEqual(hasattr(sm, "PLUGIN_ENTRY"), not stripped)
                self.assertFalse(sm.SIMD_SPEEDUP_AVAILABLE)
                self.check_config(sm)
                self.check_signatures(sm)
                self.check_search(sm)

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

    def check_signatures(self, sm):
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
