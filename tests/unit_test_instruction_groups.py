"""Instruction presentation with a synthetic IDA database and decoder."""

import sys
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

with patch.dict(sys.modules, idaapi=MagicMock()):
    import sigmaker as sm


class TestInstructionGroups(unittest.TestCase):
    def setUp(self):
        self.items = {}
        self.api = api = MagicMock()
        mock = patch.object(sm, "idaapi", api)
        mock.start()
        self.addCleanup(mock.stop)
        api.ph_get_id.return_value = api.PLFM_ARM
        api.inf_is_64bit.return_value = False
        api.inf_is_be.return_value = False
        api.get_sreg.side_effect = lambda ea, reg: int(ea >= 4)
        api.get_item_head.side_effect = lambda ea: ea
        api.get_item_size.side_effect = lambda ea: (
            len(self.items[ea][0]) if ea in self.items else 1
        )
        api.is_code.side_effect = lambda ea: ea in self.items
        api.get_flags.side_effect = lambda ea: ea
        api.insn_t.side_effect = list
        api.decode_insn.side_effect = self.decode
        api.get_bytes.side_effect = lambda ea, size: self.items[ea][0]
        api.ua_mnem.side_effect = lambda ea: self.items[ea][1]
        api.print_operand.side_effect = lambda ea, i: self.items[ea][2][i][0]
        api.tag_remove.side_effect = lambda text: text

    def decode(self, insn, ea):
        raw, _, ops = self.items[ea]
        insn.extend(SimpleNamespace(type=kind, offb=off) for _, kind, off in ops)
        return len(raw)

    def test_instruction_text_strips_tags_and_skips_missing_operands(self):
        tagged = "\x01!R0\x02!"
        self.items[0] = (
            bytes.fromhex("0100a0e3"),
            None,
            ((tagged, self.api.o_reg, 0), (None, self.api.o_imm, 0)),
        )
        self.api.tag_remove.side_effect = {tagged: "R0"}.__getitem__
        group = sm._decode_group(0, 0, 4)
        self.assertEqual(group.mnemonic, "")
        self.assertEqual(group.operands, ("R0",))
        self.api.tag_remove.assert_called_once_with(tagged)

    def test_mixed_arm_and_thumb_at_item_addresses(self):
        self.items[0] = (
            bytes.fromhex("0100a0e3"),
            "MOV",
            (("R0", self.api.o_reg, 0), ("#1", self.api.o_imm, 0)),
        )
        self.items[4] = (
            bytes.fromhex("0221"),
            "MOVS",
            (("R1", self.api.o_reg, 0), ("#2", self.api.o_imm, 0)),
        )
        arm, thumb = sm._instruction_groups(0, 6)
        self.assertEqual(
            (arm.mode, arm.mnemonic, arm.operands), ("ARM", "MOV", ("R0", "#1"))
        )
        self.assertEqual(arm.spans, ((1,), (0, 1)))
        self.assertEqual((thumb.mode, thumb.size, thumb.offset), ("Thumb", 2, 4))
        self.assertEqual(thumb.spans, ((5,), (4,)))

    def test_aarch64_memory_fields_and_unrecognized_instruction(self):
        self.api.inf_is_64bit.return_value = True
        self.items[0] = (
            bytes.fromhex("134b40b9"),
            "LDR",
            (("W19", self.api.o_reg, 0), ("[X24,#0x48]", self.api.o_displ, 0)),
        )
        self.items[4] = (bytes.fromhex("1f2003d5"), "NOP", ())
        load, nop = sm._instruction_groups(0, 8)
        self.assertEqual((load.mode, load.spans), ("AArch64", ((0,), (0, 1, 2))))
        self.assertEqual(nop.spans, ())

    def test_x86_modrm_and_separate_immediate(self):
        self.api.ph_get_id.return_value = self.api.PLFM_386
        self.api.inf_is_64bit.return_value = True
        self.items[0] = (
            bytes.fromhex("488b4310"),
            "mov",
            (("rax", self.api.o_reg, 0), ("[rbx+10h]", self.api.o_displ, 3)),
        )
        self.items[4] = (
            bytes.fromhex("83432001"),
            "add",
            (("[rbx+20h]", self.api.o_displ, 2), ("1", self.api.o_imm, 3)),
        )
        mov, add = sm._instruction_groups(0, 8)
        self.assertEqual(mov.spans, ((2,), (2, 3)))
        self.assertEqual(add.spans, ((5, 6), (7,)))

    def test_no_partial_decoding_or_false_boundaries(self):
        self.items[0] = (b"1234", "MOV", ())
        self.items[4] = (b"12", "NOP", ())
        self.api.get_item_head.side_effect = lambda ea: 0 if ea < 4 else ea
        groups = sm._instruction_groups(1, 4)
        self.assertEqual(sum(g.size for g in groups), 4)
        self.assertTrue(all(g.mode == "Raw" for g in groups))
        self.api.decode_insn.side_effect = lambda insn, ea: 0
        self.assertTrue(all(g.mode == "Raw" for g in sm._instruction_groups(0, 10)))

    def test_thumb_combined_and_unknown_encodings(self):
        ops = (("R4", self.api.o_reg, 0), ("#0x1000000", self.api.o_imm, 0))
        self.items[4] = (bytes.fromhex("01242406"), "MOVS", ops)
        self.items[8] = (bytes.fromhex("01242506"), "OTHER", ops)
        combined, unknown = sm._instruction_groups(4, 8)
        self.assertEqual(combined.spans, ((1, 2), (0, 2, 3)))
        self.assertEqual(unknown.spans, ((), ()))

    def test_push_register_extensions_and_data_chunks(self):
        self.api.ph_get_id.return_value = self.api.PLFM_386
        self.api.inf_is_64bit.return_value = True
        self.items[0] = (bytes.fromhex("4157"), "push", (("r15", self.api.o_reg, 0),))
        self.items[2] = (bytes.fromhex("55"), "push", (("rbp", self.api.o_reg, 0),))
        push, plain, data, tail = sm._instruction_groups(0, 23)
        self.assertEqual((push.spans, plain.spans), (((0, 1),), ((2,),)))
        self.assertEqual((data.size, tail.size), (16, 4))

    def test_aarch64_mov_alias_uses_rm(self):
        self.api.inf_is_64bit.return_value = True
        self.items[0] = (
            bytes.fromhex("f403012a"),
            "MOV",
            (("W20", self.api.o_reg, 0), ("W1", self.api.o_reg, 0)),
        )
        (group,) = sm._instruction_groups(0, 4)
        self.assertEqual(group.spans, ((0,), (2,)))

    def test_long_raw_range_is_partitioned_without_decoding(self):
        groups = sm._instruction_groups(None, 4097)
        self.assertEqual(
            [(g.offset, g.size) for g in groups],
            [(i, min(16, 4097 - i)) for i in range(0, 4097, 16)],
        )
        self.assertEqual(sm._instruction_groups(None, 0), [])
        self.api.decode_insn.assert_not_called()
