"""Selection generation with a small in-memory IDA database."""
import sys
import unittest
from unittest.mock import MagicMock, patch

with patch.dict(sys.modules, idaapi=MagicMock(Form=object, plugin_t=object, UI_Hooks=object)):
    import sigmaker as sm


class SelectionTests(unittest.TestCase):
    def start_patch(self, patcher):
        value = patcher.start()
        self.addCleanup(patcher.stop)
        return value

    def setUp(self):
        self.plugin = sm.SigMakerPlugin()
        self.plugin._settings_store = MagicMock()
        self.plugin._settings_store.load.return_value = sm.SigMakerSettings(wildcard_operands=False)
        self.plugin._recent = MagicMock()
        self.surface = MagicMock()
        self.start_patch(patch.object(self.plugin, "_result_surface", return_value=self.surface))
        self.display = self.start_patch(patch.object(sm.GeneratedSignature, "display"))
        self.formats = self.start_patch(patch.object(self.plugin, "_print_other_formats"))
        self.cancel = self.start_patch(patch.object(sm, "idaapi_user_canceled", return_value=False))
        self.native = sm._Speedups.current()
        self.speedups = self.start_patch(patch.object(sm._Speedups, "current"))
        self.speedups.return_value.available = False
        self.ida = self.start_patch(patch.object(sm, "idaapi"))
        self.ida.read_range_selection.return_value = True, 0, 10
        self.ida.decode_insn.return_value = 5
        self.data = b"aaaaabbbbbaaaaa"
        self.ida.get_bytes_and_mask.side_effect = lambda ea, size: (
            self.data[ea:ea + size], b"\xff" * ((size + 7) // 8)
        )
        self.ida.get_bytes.side_effect = lambda ea, size: self.data[ea:ea + size]
        self.real_find = sm.SignatureSearcher.find_all
        self.find = self.start_patch(patch.object(sm.SignatureSearcher, "find_all"))
        self.find.side_effect = self.find_matches

    def find_matches(self, pattern, **kwargs):
        raw = bytes.fromhex(pattern)
        return [sm.Match(i) for i in range(len(self.data)) if self.data.startswith(raw, i)]

    def check_result(self, offset, length):
        self.surface.show_signature_result.assert_called_once()
        call = self.surface.show_signature_result.call_args
        self.assertEqual(call.args[0].address, sm.Match(offset))
        self.assertEqual(len(call.args[0].signature), length)
        self.assertIn(f"+{offset:#x}", call.kwargs["context"])
        self.assertIn(f"{length} bytes", call.kwargs["context"])

    def test_shortest(self):
        self.plugin._action_shortest_selection()
        self.check_result(5, 5)

    def setup_segment(self):
        self.ida.get_first_seg.return_value = MagicMock(start_ea=0, end_ea=len(self.data))
        self.ida.get_next_seg.return_value = None
        self.ida.get_imagebase.return_value = 0
        self.ida.retrieve_input_file_size.return_value = len(self.data)
        self.ida.inf_get_min_ea.return_value = 0

    @unittest.skipUnless(sm._Speedups.current().available, "SIMD not built")
    def test_indexed_selection(self):
        self.speedups.return_value = self.native
        self.find.side_effect = self.real_find
        self.setup_segment()
        self.plugin._action_shortest_selection()
        self.check_result(5, 5)
        self.surface.reset_mock()
        self.plugin._action_selection_start()
        self.check_result(0, 10)

    def test_trimmed_later_anchor_beats_shorter_instruction(self):
        self.data = b"abcde12345"
        decoded = [
            sm._DecodedInstruction(0, 4, self.data[:4], 0, 0),
            sm._DecodedInstruction(4, 6, self.data[4:], 1, 5),
        ]
        with patch.object(sm, "_decode_function_for_anchors", return_value=decoded):
            self.plugin._action_shortest_selection()
        self.check_result(4, 1)
        self.assertTrue(self.find.call_args.kwargs["raise_on_cancel"])
        self.assertTrue(self.find.call_args.kwargs["skip_more_than_one"])

    def test_start(self):
        self.plugin._action_selection_start()
        self.check_result(0, 10)

    def test_no_extension_into_partial_instruction(self):
        self.ida.read_range_selection.return_value = True, 0, 9
        for action in (self.plugin._action_shortest_selection, self.plugin._action_selection_start):
            action()
        self.surface.show_signature_result.assert_not_called()
        self.display.assert_not_called()
        self.ida.get_func.assert_not_called()

    def test_cancelled_scan(self):
        self.find.side_effect = sm.UserCanceledError
        self.plugin._action_shortest_selection()
        self.surface.show_signature_result.assert_not_called()
        self.ida.msg.assert_called_with("Operation canceled by user\n")

    def test_cancel_while_decoding_data(self):
        self.ida.is_code.return_value = False
        self.cancel.return_value = True
        self.plugin._action_shortest_selection()
        self.find.assert_not_called()
        self.surface.show_signature_result.assert_not_called()
        self.ida.msg.assert_called_with("Operation canceled by user\n")

    def test_indexed_recheck_publishes_only_unique_match_at_origin(self):
        self.data = b"abcdefghij"
        self.speedups.return_value.available = True
        self.speedups.return_value.module.build_byte_index.return_value = ([], [])
        self.setup_segment()
        self.find.side_effect = [[sm.Match(5)], [sm.Match(0)]]
        with patch.object(sm, "_seed_via_index", return_value=([0], 1)):
            self.plugin._action_selection_start()
            self.ida.msg.assert_called_with(
                "Error: Could not verify a unique match at the selected address\n"
            )
            self.display.assert_not_called()
            self.surface.show_signature_result.assert_not_called()

            self.plugin._action_selection_start()
            self.display.assert_called_once()
            self.check_result(0, 5)

    def test_length_limit_applies_after_trimming(self):
        self.plugin._settings_store.load.return_value.max_single_signature_length = 4
        for prefix, scans in ((5, 0), (4, 1)):
            with self.subTest(prefix=prefix):
                self.find.reset_mock()
                decoded = [sm._DecodedInstruction(0, 5, self.data[:5], prefix, 5 - prefix)]
                with patch.object(sm, "_decode_function_for_anchors", return_value=decoded):
                    self.plugin._action_shortest_selection()
                self.assertEqual(self.find.call_count, scans)
                self.ida.msg.assert_called_with("Error: No unique signature within selection\n")
                self.surface.show_signature_result.assert_not_called()

    def test_wrong_match(self):
        self.find.side_effect = lambda *a, **kw: [sm.Match(99)]
        self.plugin._action_selection_start()
        self.surface.show_signature_result.assert_not_called()

    def test_large_full_range(self):
        self.ida.read_range_selection.return_value = True, 0, 513
        self.data = b"a" * 513
        sig = sm.Signature([sm.SignatureByte(1, False)] * 512 + [sm.SignatureByte(2, True)])
        with patch.object(sm.RangeSignatureGenerator, "_untrimmed", return_value=sig):
            self.plugin._action_copy_selection()
        self.display.assert_not_called()
        self.formats.assert_not_called()
        call = self.surface.show_signature_result.call_args
        self.assertTrue(call.kwargs["unchecked_range"])
        self.assertEqual(len(call.args[0].signature), 513)
        self.assertTrue(call.args[0].signature[-1].is_wildcard)
        self.plugin._recent.add.assert_not_called()

    def test_partial_last_instruction(self):
        self.ida.read_range_selection.return_value = True, 0, 513
        self.data = b"a" * 515

        def decode(ins, ea):
            ins.size = 5
            return 5

        self.ida.decode_insn.side_effect = decode
        self.plugin._action_copy_selection()
        call = self.surface.show_signature_result.call_args
        self.assertEqual(len(call.args[0].signature), 513)
        self.ida.get_bytes.assert_called_with(510, 3)

    def test_short_prefix(self):
        self.ida.decode_insn.return_value = 2
        self.data = b"abcdefg"
        self.ida.read_range_selection.return_value = True, 0, 6
        self.plugin._action_shortest_selection()
        self.check_result(0, 2)

    def test_data_anchors(self):
        self.ida.is_code.return_value = False
        self.data = b"aazaaa"
        self.ida.read_range_selection.return_value = True, 0, 6
        self.plugin._action_shortest_selection()
        self.check_result(2, 1)
        self.surface.reset_mock()
        self.plugin._action_selection_start()
        self.check_result(0, 3)
        self.ida.decode_insn.assert_not_called()

    def test_resume_after_invalid_instruction(self):
        self.ida.decode_insn.side_effect = [0, 5]
        self.data = b"aabcde"
        self.ida.read_range_selection.return_value = True, 0, 6
        self.plugin._action_shortest_selection()
        self.check_result(1, 5)

    def test_missing_selection(self):
        self.ida.read_range_selection.return_value = False, 0, 0
        self.plugin._action_selection_start()
        self.ida.ask_addr.assert_not_called()
        self.surface.show_signature_result.assert_not_called()

    def test_small_full_range(self):
        self.ida.read_range_selection.return_value = True, 0, 512
        self.data = b"a" * 512
        sig = sm.Signature([sm.SignatureByte(1, False)] * 511 + [sm.SignatureByte(2, True)])
        with patch.object(sm.RangeSignatureGenerator, "_untrimmed", return_value=sig):
            self.plugin._action_copy_selection()
        self.display.assert_called_once()
        self.formats.assert_called_once()
        self.assertEqual(len(self.surface.show_signature_result.call_args.args[0].signature), 512)

    def test_missing_data(self):
        self.ida.get_bytes_and_mask.side_effect = None
        self.ida.get_bytes_and_mask.return_value = b"a" * 10, b"\xff\x01"
        self.plugin._action_copy_selection()
        self.plugin._action_shortest_selection()
        self.surface.show_signature_result.assert_not_called()
        self.display.assert_not_called()

    def test_closed_window(self):
        self.plugin._result_surface.return_value = None
        self.ida.read_range_selection.return_value = True, 0, 513
        result = sm.GeneratedSignature(sm.Signature([sm.SignatureByte(1, False)]))
        with patch.object(sm.SignatureMaker, "make_signature", return_value=result):
            self.plugin._action_copy_selection()
        self.display.assert_called_once()
        self.formats.assert_called_once()
