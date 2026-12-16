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

    def segments(self, *parts):
        segs = [MagicMock(start_ea=a, end_ea=a + len(b)) for a, b in parts]
        self.api.get_first_seg.return_value = segs[0]
        self.api.get_next_seg.side_effect = [*segs[1:], None]

        def read(ea, size):
            for start, data in parts:
                if start <= ea < start + len(data):
                    return data[ea - start : ea - start + size]
            raise AssertionError(ea)

        self.api.get_bytes.side_effect = read

    def resolve_steps(self, project):
        steps = sm._project_resolution_steps(project)
        self.progress = []
        while True:
            try:
                self.progress.append(next(steps))
            except StopIteration as end:
                return end.value

    def test_snapshot_batches_reads_until_size_or_deadline(self):
        self.segments((10, b"abcdefgh"))
        with (
            patch.object(sm, "_PROJECT_CHUNK_SIZE", 2),
            patch.object(sm, "_PROJECT_SNAPSHOT_SIZE", 5),
            patch.object(sm.time, "monotonic", return_value=0) as clock,
        ):
            self.assertEqual(sm._project_snapshot(10, 18, b"x", True), b"xabcde")
            self.assertEqual(
                [c.args for c in self.api.get_bytes.call_args_list],
                [(10, 2), (12, 2), (14, 1)],
            )
            self.assertEqual(sm._project_snapshot(15, 18, b"", True), b"fgh")
            self.assertEqual(sm._project_snapshot(10, 18, b"", False), b"ab")
            clock.side_effect = [0, 0.001, 0.002]
            self.assertEqual(sm._project_snapshot(10, 18, b"", True), b"abcd")

    def test_chunk_boundaries_and_gaps(self):
        project = sm._SignatureProject.from_table(
            "Cross = AA BB\nMasked = ?A BB C?\nGap = CD EF\n"
            "Overlap = EF EF\nWide = AA ? ? EF EF"
        )
        for backend in (sm._Speedups(), sm._Speedups.current()):
            self.segments(
                (9, bytes.fromhex("00 AA BB CD")),
                (13, b"\xef" * 4),
                (99, b"\xcd"),
                (101, b"\xef"),
            )
            with sm._Speedups.use(backend), patch.object(sm, "_PROJECT_CHUNK_SIZE", 2):
                rows = self.resolve_steps(project)
            self.assertEqual(
                [r.matches for r in rows], [(10,), (10,), (12,), (13, 14), (10,)]
            )
            self.assertTrue(all(isinstance(s, str) for s in self.progress))
            self.assertGreater(len(self.progress), len(rows))
            self.assertEqual(self.api.get_bytes.call_count, 6)
            self.api.get_bytes.reset_mock()

    def test_duplicate_patterns_and_conflicts(self):
        project = sm._SignatureProject.from_table("One = AA BB\nTwo = AA BB")
        expected = sm._resolve_project(project)
        project = sm.dataclasses.replace(
            project, entries=(project.entries[0], sm._ProjectEntry("Two", "aa bb"))
        )
        self.segments((10, b"\xaa\xbb"))
        with (
            sm._Speedups.use(sm._Speedups()),
            patch.object(
                sm, "_masked_signature_bytes", wraps=sm._masked_signature_bytes
            ) as compile_pattern,
        ):
            rows = self.resolve_steps(project)
        self.assertEqual([r.reason for r in rows], [r.reason for r in expected])
        compile_pattern.assert_called_once()

    def test_can_close_during_common_anchor(self):
        self.segments((10, bytes(65536)))
        project = sm._SignatureProject.from_table("Absent = 00 F?")
        with sm._Speedups.use(sm._Speedups()):
            steps = sm._project_resolution_steps(project)
            while not self.api.get_bytes.called:
                next(steps)
            self.assertIn("Scanning", next(steps))
            steps.close()
            self.assertEqual(list(steps), [])
        self.api.get_name.assert_not_called()

    def test_partial_read_rejected(self):
        self.segments((10, b"\xaa\xbb"))
        self.api.get_bytes.side_effect = [b"\xaa"]
        with self.assertRaises(RuntimeError):
            self.resolve_steps(self.project)

    def test_verified_rows_rechecked_without_rescan(self):
        rows = sm._resolve_project(self.project)
        self.segments((10, b"\xaa\xbb" + bytes(8) + b"\xcc\xdd"))
        fresh = self.resolve_steps(self.project)
        self.assertEqual(rows, fresh)
        with patch.object(sm, "_resolve_project", side_effect=AssertionError):
            for operation in (sm._project_script, sm._apply_project_renames):
                with self.assertRaises(ValueError):
                    operation(self.project, rows, [0], False, verified_rows=fresh[:1])
                operation(self.project, rows, [0], False, verified_rows=fresh)
        self.api.set_name.assert_called_once()

    def test_masked_prefix_keeps_earliest_hit(self):
        self.segments(
            (0, bytes.fromhex("020c0907000f0e0a0a0c010e0a0b0d010709040d0d0508050f"))
        )
        project = sm._SignatureProject.from_table("Candidate = ?? 0E")
        self.assertEqual(self.resolve_steps(project)[0].matches, (5, 10))

    def test_dense_exact_hits_in_address_order(self):
        self.segments((0, bytes.fromhex("020101000100010100010002000100000200")))
        project = sm._SignatureProject.from_table("Candidate = 00 01 00")
        self.assertEqual(self.resolve_steps(project)[0].matches, (3, 8))

    def test_dense_two_byte_hits(self):
        self.segments((0, bytes.fromhex("01010101000001020100020000010001020002000000")))
        project = sm._SignatureProject.from_table("Candidate = 01 00")
        self.assertEqual(self.resolve_steps(project)[0].matches, (3, 8))
