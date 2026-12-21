"""Project persistence and reviewed rename plans against a fake IDB."""

import json
import sys
import unittest
from unittest.mock import MagicMock, patch

with patch.dict(
    sys.modules,
    idaapi=MagicMock(Form=object, plugin_t=object, UI_Hooks=object),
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

    def test_qualified_names_follow_destination_rules(self):
        name = "Game::Player::Tick"
        project = sm._SignatureProject.from_table(f"{name} := AA BB")
        rows = sm._resolve_project(project)
        script = sm._project_script(project, rows, [0], False)

        self.api.is_uname.return_value = False
        restored = sm._SignatureProject.from_bytes(project.to_bytes())
        self.assertEqual(restored.table(), f"{name} = AA BB")
        blocked = sm._resolve_project(restored)[0]
        self.assertEqual(blocked.reason, "Invalid name")
        self.assertFalse(blocked.eligible(True))
        with self.assertRaisesRegex(ValueError, "results changed"):
            sm._apply_project_renames(project, rows, [0], False)
        self.api.bin_search.side_effect = [(10, 0), (-1, 0)]
        with patch.dict(sys.modules, idaapi=self.api), self.assertRaisesRegex(
            RuntimeError, "Rename conflict"
        ):
            exec(script, {})
        self.api.set_name.assert_not_called()

        self.api.is_uname.return_value = True
        sm._apply_project_renames(project, rows, [0], False)
        self.api.set_name.assert_called_once_with(10, name, self.api.SN_CHECK | self.api.SN_NOWARN)

    def test_portable_name_limits(self):
        name = "A" * 16384
        project = sm._SignatureProject.from_table(f"{name} = AA")
        self.assertEqual(project.entries[0].name, name)
        for invalid in (name + "c", "", "  ", "\0", "\n", "\t", "\ud800", 1, None):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                entry = sm._ProjectEntry(invalid, "AA")
                sm.dataclasses.replace(project, entries=(entry,)).to_bytes()

    def test_portable_names_roundtrip_without_rename_checks(self):
        names = [
            " std::vector<int, Foo>::~vector() ",
            "crate::run::{{closure}}",
            "example.org/pkg.(*T).Run",
            'λ::operator=("//", "#", "\\")',
            "1bad",
        ]
        text = "\n".join(f"{json.dumps(n, ensure_ascii=False)} = AA BB" for n in names)
        project = sm._SignatureProject.from_table(text)
        self.assertEqual([entry.name for entry in project.entries], names)
        self.assertEqual(sm._SignatureProject.from_bytes(project.to_bytes()).table(), text)
        self.api.is_uname.assert_not_called()

    def test_script_preserves_quoted_name_as_data(self):
        name = """A'"); raise AssertionError() # \\"""
        project = sm._SignatureProject.from_table(f"{json.dumps(name)} := AA BB")
        rows = sm._resolve_project(project)
        self.api.is_uname.assert_called_once_with(name)
        script = sm._project_script(project, rows, [0], False)
        self.api.bin_search.side_effect = [(10, 0), (-1, 0)]
        with patch.dict(sys.modules, idaapi=self.api):
            exec(script, {})
        self.api.set_name.assert_called_once_with(10, name, self.api.SN_CHECK | self.api.SN_NOWARN)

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

    def functions(self):
        self.api.get_fchunk.return_value = MagicMock(refqty=1)
        self.api.is_func_tail.return_value = True
        self.api.get_func.side_effect = lambda ea: MagicMock(start_ea=ea - 4)

    def test_function_destinations(self):
        self.functions()
        self.api.get_name.side_effect = lambda ea: "existing" if ea == 6 else ""
        self.api.get_full_flags.side_effect = lambda ea: ea
        self.api.has_user_name.side_effect = lambda flags: flags == 6
        default = sm._resolve_project(self.project)
        self.assertEqual(default[0].rename_ea, 10)
        self.api.get_func.assert_not_called()
        rows = sm._resolve_project(self.project, function=True)
        self.segments((10, b"\xaa\xbb" + bytes(8) + b"\xcc\xdd"))
        self.assertEqual(rows, self.resolve_steps(self.project, function=True))
        row = rows[0]
        self.assertEqual((row.matches, row.rename_ea, row.current_name), ((10,), 6, "existing"))
        self.assertFalse(row.eligible(False))
        self.assertTrue(row.eligible(True))
        with self.assertRaises(ValueError):
            sm._apply_project_renames(self.project, rows, [0], True, verified_rows=default)
        sm._apply_project_renames(self.project, rows, [0], True)
        self.api.set_name.assert_called_once_with(6, "Alpha", 1)

    def test_function_conflicts(self):
        self.functions()
        self.api.is_func_tail.return_value = False
        self.api.get_func.side_effect = lambda ea: MagicMock(start_ea=6)
        rows = sm._resolve_project(self.project, function=True)
        self.assertEqual([r.reason for r in rows], ["Address conflict"] * 2)
        self.hits["AA BB"] = [10, 11]
        self.api.is_mapped.side_effect = lambda ea: ea != 6
        ambiguous, invalid = sm._resolve_project(self.project, function=True)
        self.assertEqual(ambiguous.status, "Ambiguous")
        self.assertIsNone(ambiguous.rename_ea)
        self.assertEqual(invalid.reason, "Invalid target")
        self.api.get_fchunk.return_value = None
        missing = sm._resolve_project(self.project, function=True)[1]
        self.assertIsNone(missing.rename_ea)
        self.assertFalse(missing.eligible(True))

    def test_function_chunk_without_owner(self):
        self.functions()
        self.api.get_func.side_effect = None
        self.api.get_func.return_value = None
        row = sm._resolve_project(self.project, function=True)[0]
        self.assertEqual(row.reason, "No containing function")
        self.assertIsNone(row.rename_ea)
        self.assertFalse(row.eligible(True))

    def test_mixed_rename_modes_rejected_even_if_verified(self):
        self.functions()
        rows = sm._resolve_project(self.project, function=True)
        rows[1] = sm._resolve_project(self.project)[1]
        with self.assertRaisesRegex(ValueError, "Inconsistent project rename mode"):
            sm._apply_project_renames(self.project, rows, [0], False, verified_rows=rows)
        self.api.set_name.assert_not_called()

    def test_changed_function_owner_blocks_both_verification_paths(self):
        self.functions()
        rows = sm._resolve_project(self.project, function=True)
        self.api.get_func.side_effect = lambda ea: MagicMock(start_ea=6 if ea == 10 else 15)
        self.segments((10, b"\xaa\xbb" + bytes(8) + b"\xcc\xdd"))
        fresh = self.resolve_steps(self.project, function=True, background=True)
        self.assertEqual(fresh, sm._resolve_project(self.project, function=True))
        self.assertEqual((rows[1].rename_ea, fresh[1].rename_ea), (16, 15))
        for verified in (None, fresh):
            with self.subTest(background=verified is not None), self.assertRaisesRegex(
                ValueError, "Project results changed"
            ):
                sm._apply_project_renames(
                    self.project, rows, [0, 1], False, verified_rows=verified
                )
        self.api.set_name.assert_not_called()

    def test_function_script_and_apply_recheck_ownership(self):
        self.functions()
        rows = sm._resolve_project(self.project, function=True)
        script = sm._project_script(self.project, rows, [0, 1], False)
        with patch.dict(sys.modules, idaapi=self.api):
            for second in (MagicMock(refqty=2), None):
                self.api.get_fchunk.side_effect = lambda ea: second if ea == 20 else MagicMock(refqty=1)
                with self.assertRaises(ValueError):
                    sm._apply_project_renames(self.project, rows, [0, 1], True)
                self.api.bin_search.side_effect = [(10, 0), (-1, 0), (20, 0), (-1, 0)]
                with self.assertRaises(RuntimeError):
                    exec(script, {})
            self.api.get_fchunk.side_effect = None
            self.api.get_func.side_effect = lambda ea: MagicMock(start_ea=ea - 5)
            self.api.bin_search.side_effect = [(10, 0), (-1, 0)]
            with self.assertRaises(RuntimeError):
                exec(script, {})
            self.api.set_name.assert_not_called()
            self.functions()
            self.api.bin_search.side_effect = [(10, 0), (-1, 0), (20, 0), (-1, 0)]
            exec(script, {})
            self.assertEqual([c.args[0] for c in self.api.set_name.call_args_list], [6, 16])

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

    def test_invalid_selection(self):
        self.api.get_name.side_effect = lambda ea: "Alpha" if ea == 10 else ""
        rows = sm._resolve_project(self.project)
        self.assertEqual(rows[0].reason, "Already named")
        for indices in ([], [1, 1], [True], [-1], [2]):
            with self.subTest(indices=indices), self.assertRaisesRegex(
                ValueError, "Select eligible"
            ):
                sm._apply_project_renames(self.project, rows, indices, False)
        with self.assertRaisesRegex(ValueError, "blocked renames"):
            sm._apply_project_renames(self.project, rows, [1, 0], True)
        self.api.set_name.assert_not_called()

    def test_empty_project_and_search_error(self):
        empty = sm.dataclasses.replace(self.project, entries=())
        self.assertEqual(sm._resolve_project(empty), [])
        sm.SignatureSearcher.find_all.assert_not_called()
        sm.SignatureSearcher.find_all.side_effect = [ValueError("Bad pattern"), []]
        invalid, missing = sm._resolve_project(self.project)
        self.assertEqual((invalid.status, invalid.reason), ("Invalid", "Bad pattern"))
        self.assertFalse(invalid.eligible(True))
        self.assertEqual(missing.status, "Missing")

    def test_invalid_names_block_override(self):
        project = sm.dataclasses.replace(
            self.project,
            entries=(sm._ProjectEntry("bad-name", "AA BB"), self.project.entries[1]),
        )
        self.api.is_uname.return_value = False
        for row in sm._resolve_project(project):
            self.assertEqual(row.reason, "Invalid name")
            self.assertFalse(row.eligible(True))
        self.api.is_uname.assert_any_call("bad-name")
        self.api.is_uname.assert_any_call("Beta")

    def test_ida_rejection_reports_partial_rename(self):
        rows = sm._resolve_project(self.project)
        self.api.set_name.side_effect = [True, False]
        self.assertEqual(
            sm._apply_project_renames(self.project, rows, [0, 1], False),
            "Renamed 1 of 2. IDA rejected Beta at 0x14.",
        )

    def test_script_requires_input_digest(self):
        for digest in (None, bytes(15)):
            self.api.retrieve_input_file_md5.return_value = digest
            rows = sm._resolve_project(self.project)
            with self.subTest(digest=digest), self.assertRaisesRegex(
                ValueError, "Cannot identify target input file"
            ):
                sm._project_script(self.project, rows, [0], False)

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

    def resolve_steps(self, project, **kwargs):
        steps = sm._project_resolution_steps(project, **kwargs)
        self.progress = []
        while True:
            try:
                step = next(steps)
            except StopIteration as end:
                return end.value
            self.progress.append(step)
            if isinstance(step, sm._ProjectChunk):
                self.progress.extend(step.scan())

    def test_invalid_segment_order(self):
        for parts in (((10, b""),), ((10, b"abc"), (12, b"d"))):
            self.segments(*parts)
            with self.subTest(parts=parts), self.assertRaisesRegex(
                RuntimeError, "Invalid IDA segment order"
            ):
                self.resolve_steps(self.project)
        self.api.get_name.assert_not_called()

    def test_background_snapshot_rebuilds_overlap_without_rereading(self):
        self.segments((10, bytes.fromhex("00 AA BB CC DD 00")))
        snapshot = sm._ProjectSnapshot(1, ((10, 16),))
        self.assertFalse(snapshot.fits(0))
        self.assertFalse(snapshot.fits(5))
        self.assertTrue(snapshot.fits(6))
        with patch.object(sm, "_PROJECT_SNAPSHOT_SIZE", 2):
            rows = self.resolve_steps(self.project, snapshot=snapshot, background=True)
        self.assertEqual([r.matches for r in rows], [(11,), (13,)])
        self.assertTrue(snapshot.complete)
        self.api.get_bytes.reset_mock()
        wide = sm._SignatureProject.from_table("Wide = AA BB CC DD")
        with patch.object(sm, "_PROJECT_SNAPSHOT_SIZE", 5):
            rows = self.resolve_steps(wide, snapshot=snapshot, background=True)
        self.assertEqual(rows[0].matches, (11,))
        self.assertEqual(
            [s.address for s in self.progress if isinstance(s, sm._ProjectChunk)],
            [10, 14],
        )
        self.api.get_bytes.assert_not_called()

    def test_native_overlapping_hits_leave_snapshot_incomplete(self):
        native = sm._Speedups.current().module or MagicMock(
            Signature=bytes.fromhex, scan_bytes=lambda data, sig: bytes(data).find(sig)
        )
        self.segments((10, bytes.fromhex("00 AA AA AA FF")))
        snapshot = sm._ProjectSnapshot(1, ((10, 15),))
        project = sm._SignatureProject.from_table("Repeat = AA AA")
        with patch.object(sm, "_PROJECT_SNAPSHOT_SIZE", 2):
            rows = self.resolve_steps(project, snapshot=snapshot, native=native)
        self.assertEqual(rows[0].matches, (11, 12))
        self.assertFalse(snapshot.complete)
        self.assertEqual(self.api.get_bytes.call_count, 2)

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

    def test_mixed_per_entry_rename_targets_resolve_apply_and_export_together(self):
        from dataclasses import replace

        self.functions()
        mixed = replace(
            self.project,
            entries=(
                replace(self.project.entries[0], function=True),
                replace(self.project.entries[1], function=False),
            ),
        )
        rows = sm._resolve_project(mixed, function=False)
        self.assertEqual([(r.matches[0], r.rename_ea, r.function) for r in rows], [
            (10, 6, True),
            (20, 20, False),
        ])
        self.assertEqual(
            sm._resolve_project(mixed, function=True),
            rows,
        )
        script = sm._project_script(mixed, rows, [0, 1], False)
        self.api.bin_search.side_effect = [(10, 0), (-1, 0), (20, 0), (-1, 0)]
        with patch.dict(sys.modules, idaapi=self.api):
            exec(script, {})
        self.assertEqual(
            [c.args[:2] for c in self.api.set_name.call_args_list],
            [(6, "Alpha"), (20, "Beta")],
        )
        self.api.set_name.reset_mock()
        result = sm._apply_project_renames(mixed, rows, [0, 1], False)
        self.assertEqual(result, "Renamed 2 of 2.")
        self.assertEqual(
            [c.args[:2] for c in self.api.set_name.call_args_list],
            [(6, "Alpha"), (20, "Beta")],
        )
