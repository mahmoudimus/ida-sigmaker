"""Project persistence and reviewed rename plans against a fake IDB."""

import json
import sys
import unittest
from unittest.mock import MagicMock, patch

with patch.dict(
    sys.modules,
    {
        key: MagicMock(Form=object, plugin_t=object, UI_Hooks=object)
        for key in ("idaapi", "ida_registry", "ida_allins", "idc")
    },
):
    import sigmaker as sm


class ProjectTests(unittest.TestCase):
    def setUp(self):
        self.api = api = MagicMock(BADADDR=-1, SN_CHECK=0, SN_NOWARN=1)
        api.get_root_filename.return_value = "target"
        api.retrieve_input_file_md5.return_value = bytes(16)
        api.inf_get_procname.return_value = "metapc"
        api.inf_get_min_ea.return_value = 0
        api.inf_get_max_ea.return_value = 100
        api.get_name_ea.return_value = -1
        api.has_user_name.return_value = False
        api.get_name.return_value = ""
        api.is_tail.return_value = False
        api.is_uname.return_value = True
        api.compiled_binpat_vec_t.return_value.empty.return_value = False
        api.is_mapped.return_value = True
        api.set_name.return_value = True
        self.hits = {"AA BB": [10], "CC DD": [20]}
        for stub in (
            patch.object(sm, "idaapi", api),
            patch.object(sm, "_load_search_buffer", return_value=None),
            patch.object(
                sm.SignatureSearcher,
                "find_all",
                side_effect=lambda p, **kw: [
                    sm.Match(ea) for ea in self.hits.get(p, [])
                ],
            ),
        ):
            stub.start()
            self.addCleanup(stub.stop)
        self.project = sm._SignatureProject.from_table("Alpha = AA BB\nBeta := CC DD")

    def test_roundtrip(self):
        p = self.project
        self.assertEqual(p, sm._SignatureProject.from_bytes(p.to_bytes()))
        self.assertEqual(p.entries, sm._SignatureProject.from_table(p.table()).entries)
        obj = json.loads(p.to_bytes())
        obj["source"] = 123
        self.assertEqual(
            sm._SignatureProject.from_bytes(json.dumps(obj).encode()).source, "123"
        )
        for change in (
            {"version": True},
            {"version": 2},
            {"entries": [None]},
            {"source": []},
        ):
            with self.assertRaises(ValueError):
                sm._SignatureProject.from_bytes(json.dumps(obj | change).encode())
        with self.assertRaises(ValueError):
            sm._SignatureProject.from_bytes(b" " * (sm._PROJECT_MAX_BYTES + 1))

    def test_reject_bad_table(self):
        for text in ("", "AA BB", "X = ? ?", "X = garbage", "x-y = AA", "X = AA\nBB"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                sm._SignatureProject.from_table(text)

    def test_conflicts_and_missing(self):
        self.hits["CC DD"] = [10]
        self.assertEqual(
            [r.reason for r in sm._resolve_project(self.project)],
            ["Address conflict"] * 2,
        )
        duplicate = sm._SignatureProject.from_table("One = AA BB\nOne = CC DD")
        self.assertTrue(
            all(r.reason == "Duplicate name" for r in sm._resolve_project(duplicate))
        )
        self.hits = {"AA BB": [10, 11]}
        self.assertEqual(
            [r.status for r in sm._resolve_project(self.project)],
            ["Ambiguous", "Missing"],
        )

    def test_protection(self):
        self.api.get_name.return_value = "existing"
        self.api.has_user_name.return_value = True
        row = sm._resolve_project(self.project)[0]
        self.assertFalse(row.eligible(False))
        self.assertTrue(row.eligible(True))
        self.api.get_name_ea.return_value = 40
        self.assertFalse(sm._resolve_project(self.project)[0].eligible(True))
        self.api.get_name_ea.return_value = -1
        self.api.is_tail.return_value = True
        self.assertFalse(sm._resolve_project(self.project)[0].eligible(True))

    def test_stale_plan_stops_before_writing(self):
        rows = sm._resolve_project(self.project)
        self.hits["CC DD"] = [21]
        with self.assertRaises(ValueError):
            sm._apply_project_renames(self.project, rows, [0, 1], False)
        self.api.set_name.assert_not_called()
        self.hits["CC DD"] = [20]
        sm._apply_project_renames(self.project, rows, [1], False)
        self.api.set_name.assert_called_once()
        self.assertEqual(self.api.set_name.call_args.args[:2], (20, "Beta"))

    def test_script_guards(self):
        rows = sm._resolve_project(self.project)
        script = sm._project_script(self.project, rows, [0, 1], False)
        with patch.dict(sys.modules, idaapi=self.api):
            self.api.bin_search.side_effect = [(10, 0), (-1, 0), (20, 0), (30, 0)]
            with self.assertRaises(RuntimeError):
                exec(script, {})
            self.api.set_name.assert_not_called()
            self.api.bin_search.side_effect = [(10, 0), (-1, 0), (20, 0), (-1, 0)]
            exec(script, {})
            self.assertEqual(self.api.set_name.call_count, 2)

    def test_same_filename_different_input(self):
        rows = sm._resolve_project(self.project)
        script = sm._project_script(self.project, rows, [0], False)
        self.api.retrieve_input_file_md5.return_value = b"a" * 16
        with patch.dict(sys.modules, idaapi=self.api), self.assertRaises(RuntimeError):
            exec(script, {})
        with self.assertRaises(ValueError):
            sm._apply_project_renames(self.project, rows, [0], False)
        self.api.set_name.assert_not_called()

    def test_script_blocks_new_user_names_even_with_override(self):
        rows = sm._resolve_project(self.project)
        script = sm._project_script(self.project, rows, [0], True)
        self.api.has_user_name.return_value = True
        self.api.bin_search.side_effect = [(10, 0), (-1, 0)]
        with patch.dict(sys.modules, idaapi=self.api), self.assertRaises(RuntimeError):
            exec(script, {})
        self.api.set_name.assert_not_called()
