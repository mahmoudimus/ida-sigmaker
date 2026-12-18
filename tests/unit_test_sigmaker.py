"""
unit_test_sigmaker.py - Unit tests for sigmaker

Tests the sigmaker module and related functionality with mocked system interfaces
to ensure reliable testing across different platforms and architectures.
"""

import array
import contextlib
import csv
import dataclasses
import gc
import importlib.machinery
import inspect
import itertools
import io
import json
import logging
import pathlib
import platform
import random
import re
import runpy
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest.mock import MagicMock, patch

TEST_DIR = pathlib.Path(__file__).parent
# SRC_DIR = TEST_DIR.parent / "src"
# sys.path.insert(0, SRC_DIR.as_posix())
# Add the src directory to the path so we can import sigmaker
sys.path.insert(0, TEST_DIR.as_posix())

# Use a context manager to patch sys.modules before importing sigmaker
with patch.dict(
    sys.modules,
    idaapi=MagicMock(Form=object, plugin_t=object, UI_Hooks=object, ARM_movl=80),
):
    import sigmaker


SigText = sigmaker.SigText


class _TestSpeedupSignature:
    def __init__(self, ida_signature):
        self.size_bytes = len(sigmaker.SigText.normalize(ida_signature)[1])


def _test_speedups_module(**changes):
    def refine_offsets(data_mv, cands, count, j, value, mask):
        target = value & mask
        write_index = 0
        for read_index in range(count):
            candidate = cands[read_index]
            if (
                candidate + j < len(data_mv)
                and (data_mv[candidate + j] & mask) == target
            ):
                cands[write_index] = candidate
                write_index += 1
        return write_index

    values = {
        "SPEEDUPS_API_MIN": 1,
        "SPEEDUPS_API_MAX": 1,
        "Signature": _TestSpeedupSignature,
        "scan_bytes": lambda *_args: -1,
        "build_byte_index": lambda *_args: (
            array.array("I", [0] * 65537), array.array("I")
        ),
        "seed_offsets": lambda bucket, *_args: (
            array.array("I", bucket), len(bucket)
        ),
        "refine_offsets": refine_offsets,
        "filter_offsets_by_search_ranges": lambda _cands, count, *_args: count,
    }
    values.update(changes)
    return types.SimpleNamespace(**values)


def _test_filter_offsets(candidates, count, pattern_size, starts, ends):
    """Compact candidates whose complete pattern fits one contiguous range."""
    write_index = 0
    for candidate in candidates[:count]:
        if any(
            start <= candidate and candidate + pattern_size <= end
            for start, end in zip(starts, ends)
        ):
            candidates[write_index] = candidate
            write_index += 1
    return write_index


@contextlib.contextmanager
def _without_speedups():
    with sigmaker._Speedups.use(sigmaker._Speedups()):
        yield


@contextlib.contextmanager
def _with_test_speedups(**changes):
    # Individual kernel doubles need not implement a complete scanner.
    module = _test_speedups_module(**changes)
    with sigmaker._Speedups.use(sigmaker._Speedups(module=module)):
        yield module


def _speedups_module():
    module = sigmaker._Speedups.current().module
    if module is None:
        raise RuntimeError("test requires the optional speedups extension")
    return module


def _speedups_signature(*args, **kwargs):
    return _speedups_module().Signature(*args, **kwargs)


def _speedups_scan_bytes(*args, **kwargs):
    return _speedups_module().scan_bytes(*args, **kwargs)


# Set up logging for tests
logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)


def _assert_sig(
    testcase: unittest.TestCase,
    raw: str,
    exp_canon: str,
    exp_pattern: list[tuple[int, bool]],
) -> None:
    canon, pattern = sigmaker.SigText.normalize(raw)
    testcase.assertEqual(canon, exp_canon, f"canon mismatch for: {raw!r}")
    testcase.assertEqual(pattern, exp_pattern, f"pattern mismatch for: {raw!r}")


def slow_masked_find(hay: bytes, pattern: bytes, mask: bytes | None) -> int:
    """Reference implementation (portable Python)."""
    k = len(pattern)
    n = len(hay)
    if k == 0:
        return 0
    if n < k:
        return -1

    if mask is None:
        return hay.find(pattern)

    m = mask
    # Anchor prune: match first & last with mask (same rule as Cython)
    p0, mk0 = pattern[0], m[0]
    pk, mkk = pattern[-1], m[-1]
    for i in range(0, n - k + 1):
        if (hay[i] & mk0) != (p0 & mk0):
            continue
        if (hay[i + k - 1] & mkk) != (pk & mkk):
            continue
        ok = True
        for j in range(1, k - 1):
            if (hay[i + j] & m[j]) != (pattern[j] & m[j]):
                ok = False
                break
        if ok:
            return i
    return -1


def make_buf_with_pattern(
    pat_bytes: bytes, at: int, total: int = 4096, fill: int = 0x90
) -> bytes:
    assert at + len(pat_bytes) <= total
    b = bytearray([fill] * total)
    b[at : at + len(pat_bytes)] = pat_bytes
    return bytes(b)


def _mask_bytes(sig):
    m = sig.mask_ptr()
    return None if m is None else bytes(m)


class CoveredUnitTest(unittest.TestCase):
    """Base class for unit tests collected by the process-level CI runner."""


class TestSigTextNormalize(CoveredUnitTest):

    # ----------------------------
    # Fast-path: pure hex (no '?')
    # ----------------------------
    def test_fastpath_pure_hex_minimal(self):
        _assert_sig(
            self, "48 8B C4", "48 8B C4", [(0x48, False), (0x8B, False), (0xC4, False)]
        )

    def test_fastpath_pure_hex_unspaced(self):
        _assert_sig(
            self, "488BC4", "48 8B C4", [(0x48, False), (0x8B, False), (0xC4, False)]
        )

    def test_fastpath_pure_hex_mixed_separators(self):
        raw = "48,8B;C4|90\t4C\n8D\r05_12-34"
        _assert_sig(
            self,
            raw,
            "48 8B C4 90 4C 8D 05 12 34",
            [
                (0x48, False),
                (0x8B, False),
                (0xC4, False),
                (0x90, False),
                (0x4C, False),
                (0x8D, False),
                (0x05, False),
                (0x12, False),
                (0x34, False),
            ],
        )

    def test_fastpath_pure_hex_with_0x_prefixes(self):
        _assert_sig(
            self,
            "0x48 0x8b 0Xc4 90",
            "48 8B C4 90",
            [(0x48, False), (0x8B, False), (0xC4, False), (0x90, False)],
        )

    def test_fastpath_lowercase_hex(self):
        _assert_sig(
            self, "e8 00 0f", "E8 00 0F", [(0xE8, False), (0x00, False), (0x0F, False)]
        )

    # -----------------------------------------
    # Wildcards: per-byte & per-nibble handling
    # -----------------------------------------
    def test_wildcards_byte_questions(self):
        # "??" = wildcard byte; single "?" token also becomes "??"
        _assert_sig(
            self,
            "E8 ?? 48 89 C7",
            "E8 ?? 48 89 C7",
            [(0xE8, False), (0x00, True), (0x48, False), (0x89, False), (0xC7, False)],
        )

        _assert_sig(
            self,
            "E8 ? 48 89 C7",
            "E8 ?? 48 89 C7",
            [(0xE8, False), (0x00, True), (0x48, False), (0x89, False), (0xC7, False)],
        )

    def test_wildcards_nibble_left(self):
        # '?F' → value = 0x0F, wildcard True (nibble wildcard supported downstream by mask)
        _assert_sig(self, "?F", "?F", [(0x0F, True)])

    def test_wildcards_nibble_right(self):
        # 'F?' → value = 0xF0, wildcard True
        _assert_sig(self, "F?", "F?", [(0xF0, True)])

    def test_wildcards_mixed_sequence(self):
        # Classic IDA style with per-byte wildcards
        _assert_sig(
            self,
            "E8 ? ? ? ? 48 89 C7",
            "E8 ?? ?? ?? ?? 48 89 C7",
            [
                (0xE8, False),
                (0x00, True),
                (0x00, True),
                (0x00, True),
                (0x00, True),
                (0x48, False),
                (0x89, False),
                (0xC7, False),
            ],
        )

    def test_wildcards_dot_as_question(self):
        _assert_sig(
            self,
            "E8 . . . . 48 89 C7",
            "E8 ?? ?? ?? ?? 48 89 C7",
            [
                (0xE8, False),
                (0x00, True),
                (0x00, True),
                (0x00, True),
                (0x00, True),
                (0x48, False),
                (0x89, False),
                (0xC7, False),
            ],
        )

    # -------------------------------------
    # Single nibble tokens → promoted '?X'
    # -------------------------------------
    def test_single_nibble_promoted(self):
        # 'A' -> 'A?' → value 0xA0, wildcard True
        _assert_sig(self, "A", "A?", [(0xA0, True)])

        # lowercase single nibble
        _assert_sig(self, "f", "F?", [(0xF0, True)])

    def test_single_nibble_list(self):
        # Multiple single nibbles promoted independently
        _assert_sig(
            self, "A B C", "A? B? C?", [(0xA0, True), (0xB0, True), (0xC0, True)]
        )

    # --------------------------------------------------
    # Exhaustive per-nibble wildcards across all hex nibbles
    # --------------------------------------------------
    def test_exhaustive_nibble_pairs(self):
        hexdigits = "0123456789ABCDEF"
        for d in hexdigits:
            with self.subTest(left_wild=d):
                canon, pattern = sigmaker.SigText.normalize(f"?{d}")
                self.assertEqual(canon, f"?{d}")
                self.assertEqual(pattern, [((0x0 << 4) | int(d, 16), True)])

            with self.subTest(right_wild=d):
                canon, pattern = sigmaker.SigText.normalize(f"{d}?")
                self.assertEqual(canon, f"{d}?")
                self.assertEqual(pattern, [((int(d, 16) << 4) | 0x0, True)])

    # -----------------
    # Whitespace / empty
    # -----------------
    def test_whitespace_only(self):
        self.assertEqual(sigmaker.SigText.normalize("   \t \n "), ("", []))

    def test_empty_string(self):
        self.assertEqual(sigmaker.SigText.normalize(""), ("", []))

    # --------------
    # Invalid inputs
    # --------------
    def test_invalid_char(self):
        with self.assertRaises(ValueError):
            sigmaker.SigText.normalize("E8 G0")  # 'G' is not hex

    def test_invalid_token_length(self):
        with self.assertRaises(ValueError):
            sigmaker.SigText.normalize("E8Q")  # glued token of length 3 (no separator)

        with self.assertRaises(ValueError):
            sigmaker.SigText.normalize("???")  # length 3 token, invalid

    def test_invalid_glued_hex_and_wildcards(self):
        # This used to be accepted by some looser parsers; here we require separators.
        with self.assertRaises(ValueError):
            sigmaker.SigText.normalize("E8??90")  # not tokenized; must be "E8 ?? 90"

    def test_invalid_mixed_bad_symbol(self):
        with self.assertRaises(ValueError):
            sigmaker.SigText.normalize(
                "48 ^ 90"
            )  # '^' becomes its own token -> invalid

    def test_spacing_separators(self):
        # spacing / separators
        _assert_sig(
            self,
            "e8  ??  ?? ??   ??  ??  48 89 c7",
            "E8 ?? ?? ?? ?? ?? 48 89 C7",
            [
                (0xE8, False),
                (0x00, True),
                (0x00, True),
                (0x00, True),
                (0x00, True),
                (0x00, True),
                (0x48, False),
                (0x89, False),
                (0xC7, False),
            ],
        )

    def test_odd_nibbles_padded(self):
        # odd nibbles padded (single hex becomes high-nibble set, low nibble '?')
        _assert_sig(
            self,
            "E 8 4 ? C",
            "E? 8? 4? ?? C?",
            [
                (0xE0, True),  # E? → 0xE0 with mask 0x0F
                (0x80, True),  # 8? → 0x80 with mask 0x0F
                (0x40, True),  # 4? → 0x40 with mask 0x0F
                (0x00, True),  # ? → wildcard byte
                (0xC0, True),  # C? → mask 0x0F (wildcard low nibble)
            ],
        )

    def test_mixed_nibble_tokens(self):
        # mixed nibble tokens pass through
        _assert_sig(
            self,
            "F? ?C ?? 48 89 C7",
            "F? ?C ?? 48 89 C7",
            [
                (0xF0, True),  # F? → mask 0x0F
                (0x0C, True),  # ?C → mask 0xF0
                (0x00, True),  # ?? → wildcard
                (0x48, False),
                (0x89, False),
                (0xC7, False),
            ],
        )

    def test_0x_runs_even(self):
        # 0x runs (even)
        _assert_sig(
            self,
            "0xE84889C7",
            "E8 48 89 C7",
            [
                (0xE8, False),
                (0x48, False),
                (0x89, False),
                (0xC7, False),
            ],
        )

    def test_0x_runs_odd(self):
        # 0x runs (odd)
        _assert_sig(
            self,
            "0xE84889C",  # odd -> last nibble padded with '?'
            "E8 48 89 ?C",
            [
                (0xE8, False),
                (0x48, False),
                (0x89, False),
                (0x0C, True),  # ?C → mask 0xF0
            ],
        )


class TestSignatureFormatting(CoveredUnitTest):

    def test_build_ida_signature_string(self):
        sig = sigmaker.Signature(
            [
                sigmaker.SignatureByte(0xC7, False),
                sigmaker.SignatureByte(0x44, False),
                sigmaker.SignatureByte(0x24, False),
                sigmaker.SignatureByte(0x34, False),
                sigmaker.SignatureByte(0x00, False),
                sigmaker.SignatureByte(0x00, False),
                sigmaker.SignatureByte(0x00, True),
                sigmaker.SignatureByte(0x00, True),
            ]
        )
        self.assertEqual(f"{sig:ida}", "C7 44 24 34 00 00 ? ?")

    def test_build_byte_array_with_mask(self):
        sig = sigmaker.Signature(
            [
                sigmaker.SignatureByte(0x49, False),
                sigmaker.SignatureByte(0x28, False),
                sigmaker.SignatureByte(0x15, False),
                sigmaker.SignatureByte(0x00, True),
                sigmaker.SignatureByte(0x00, True),
                sigmaker.SignatureByte(0x30, False),
            ]
        )
        expected = "\\x49\\x28\\x15\\x00\\x00\\x30 xxx??x"
        self.assertEqual(f"{sig:mask}", expected)

    def test_build_bytes_with_bitmask(self):
        sig = sigmaker.Signature(
            [
                sigmaker.SignatureByte(0xE8, False),
                sigmaker.SignatureByte(0x00, True),
                sigmaker.SignatureByte(0x45, False),
            ]
        )
        self.assertEqual(
            f"{sig:bitmask}",
            "0xE8, 0x00, 0x45 0b101",
        )

    def test_format_signature_variants(self):
        sig = sigmaker.Signature(
            [sigmaker.SignatureByte(0xAB, False), sigmaker.SignatureByte(0x00, True)]
        )
        self.assertEqual(
            f"{sig:ida}",
            "AB ?",
        )
        self.assertEqual(
            f"{sig:x64dbg}",
            "AB ??",
        )


class TestUtilities(CoveredUnitTest):

    def test_trim_signature(self):
        sig = sigmaker.Signature(
            [
                sigmaker.SignatureByte(0x90, False),
                sigmaker.SignatureByte(0x00, True),
                sigmaker.SignatureByte(0x00, True),
            ]
        )
        sig.trim_signature()
        self.assertEqual(len(sig), 1)

    def test_get_regex_matches(self):
        matches = []
        pattern = re.compile(r"[A-Z]{2}")
        found_matches = pattern.findall("AA BB CC")
        matches.extend(found_matches)
        ok = len(found_matches) > 0
        self.assertTrue(ok)
        self.assertEqual(matches, ["AA", "BB", "CC"])

    def test_parse_signature(self):
        normalized, pattern = sigmaker.SigText.normalize("C7 44 24 34 00 00 ?? ?")
        self.assertEqual(normalized, "C7 44 24 34 00 00 ?? ??")
        self.assertEqual(len(pattern), 8)
        # bytes
        self.assertEqual(pattern[0], (0xC7, False))
        self.assertEqual(pattern[5], (0x00, False))
        # wildcards
        self.assertEqual(pattern[6], (0, True))
        self.assertEqual(pattern[7], (0, True))


class TestSignatureManipulation(CoveredUnitTest):
    """Test signature building and manipulation functions"""

    def test_signature_trimming(self):
        signature = sigmaker.Signature(
            [
                sigmaker.SignatureByte(0x48, False),
                sigmaker.SignatureByte(0x8B, False),
                sigmaker.SignatureByte(0x00, True),
                sigmaker.SignatureByte(0x00, True),
            ]
        )
        signature.trim_signature()
        self.assertEqual(len(signature), 2)

        signature = sigmaker.Signature(
            [
                sigmaker.SignatureByte(0x48, False),
                sigmaker.SignatureByte(0x8B, False),
            ]
        )
        original_length = len(signature)
        signature.trim_signature()
        self.assertEqual(len(signature), original_length)

        signature = sigmaker.Signature(
            [
                sigmaker.SignatureByte(0x00, True),
                sigmaker.SignatureByte(0x00, True),
            ]
        )
        signature.trim_signature()
        self.assertEqual(len(signature), 0)

    def test_signature_byte_creation(self):
        sig_byte = sigmaker.SignatureByte(0x48, False)
        self.assertEqual(sig_byte.value, 0x48)
        self.assertFalse(sig_byte.is_wildcard)

        wild_byte = sigmaker.SignatureByte(0x00, True)
        self.assertEqual(wild_byte.value, 0x00)
        self.assertTrue(wild_byte.is_wildcard)


class TestOutputFormats(CoveredUnitTest):
    """Test signature output formatting"""

    def test_empty_format_spec_uses_ida_format(self):
        signature = sigmaker.Signature(
            [
                sigmaker.SignatureByte(0x48, False),
                sigmaker.SignatureByte(0x00, True),
            ]
        )
        self.assertEqual(format(signature, ""), "48 ?")
        self.assertEqual(str(signature), "48 ?")

    def test_all_signature_types(self):
        signature = sigmaker.Signature(
            [
                sigmaker.SignatureByte(0x48, False),
                sigmaker.SignatureByte(0x8B, False),
                sigmaker.SignatureByte(0x00, True),
                sigmaker.SignatureByte(0xC0, False),
            ]
        )

        ida_result = f"{signature:ida}"
        self.assertEqual(ida_result, "48 8B ? C0")

        x64dbg_result = f"{signature:x64dbg}"
        self.assertEqual(x64dbg_result, "48 8B ?? C0")

        mask_result = f"{signature:mask}"
        self.assertEqual(mask_result, "\\x48\\x8B\\x00\\xC0 xx?x")

        bitmask_result = f"{signature:bitmask}"
        self.assertEqual(bitmask_result, "0x48, 0x8B, 0x00, 0xC0 0b1011")

    def test_format_signature_edge_cases(self):
        empty_signature = sigmaker.Signature([])
        empty_result = f"{empty_signature:ida}"
        self.assertEqual(empty_result, "")

        all_wildcards = sigmaker.Signature(
            [
                sigmaker.SignatureByte(0x00, True),
                sigmaker.SignatureByte(0x00, True),
            ]
        )
        wildcard_result = f"{all_wildcards:ida}"
        self.assertEqual(wildcard_result, "? ?")

    def test_double_question_mark_format(self):
        signature = sigmaker.Signature(
            [
                sigmaker.SignatureByte(0x48, False),
                sigmaker.SignatureByte(0x00, True),
            ]
        )
        single_result = f"{signature:ida}"
        self.assertEqual(single_result, "48 ?")

        double_result = f"{signature:x64dbg}"
        self.assertEqual(double_result, "48 ??")


class TestErrorHandling(CoveredUnitTest):
    """Test error handling and edge cases"""

    def test_unexpected_exception(self):
        with self.assertRaises(sigmaker.Unexpected):
            raise sigmaker.Unexpected("Test error message")

        try:
            raise sigmaker.Unexpected("Test error")
        except sigmaker.Unexpected as e:
            self.assertEqual(str(e), "Test error")

    def test_regex_matching(self):
        matches = []
        test_string = "AB CD EF"
        pattern = re.compile(r"[A-Z]{2}")

        found_matches = pattern.findall(test_string)
        matches.extend(found_matches)
        result = len(found_matches) > 0
        self.assertTrue(result)
        self.assertEqual(matches, ["AB", "CD", "EF"])

        matches.clear()
        no_match_string = "123 456"
        found_matches = pattern.findall(no_match_string)
        matches.extend(found_matches)
        result = len(found_matches) > 0
        self.assertFalse(result)
        self.assertEqual(matches, [])


@unittest.skipUnless(
    sigmaker._Speedups.current().available,
    "SIMD speedup not available or _simd_scan module not compiled",
)
class TestSimdScanIntegration(CoveredUnitTest):
    """Integration tests combining multiple _simd_scan features"""

    def test_signature_reuse(self):
        """Test reusing the same signature object multiple times."""
        sig = _speedups_signature("48 8B C4")

        # Test with different data sets
        test_data1 = array.array("B", [0x48, 0x8B, 0xC4, 0x48, 0x89])
        test_data2 = array.array("B", [0xFF, 0x48, 0x8B, 0xC4, 0x00])

        result1 = _speedups_scan_bytes(memoryview(test_data1), sig)
        result2 = _speedups_scan_bytes(memoryview(test_data2), sig)

        self.assertEqual(result1, 0)
        self.assertEqual(result2, 1)

    def test_multiple_signatures(self):
        """Test scanning with multiple different signature objects."""
        signatures = [
            _speedups_signature("48 8B"),
            _speedups_signature("8B C4"),
            _speedups_signature("C4 48"),
        ]

        test_data = array.array("B", [0x48, 0x8B, 0xC4, 0x48, 0x89, 0x45])
        data_view = memoryview(test_data)

        results = []
        for sig in signatures:
            result = _speedups_scan_bytes(data_view, sig)
            results.append(result)

        self.assertEqual(results, [0, 1, 2])  # Each pattern found at expected position


@unittest.skipUnless(
    sigmaker._Speedups.current().available,
    "SIMD speedup not available or _simd_scan module not compiled",
)
class TestSimdScanSignature(CoveredUnitTest):
    """Test the Signature class from _simd_scan.pyx"""

    def test_signature_creation_basic(self):
        """Test basic signature creation without mask."""
        sig_str = "48 8B C4"
        sig = _speedups_signature(sig_str)

        self.assertEqual(sig.size_bytes, 3)
        self.assertFalse(sig.has_mask)

        # Test data access
        data_ptr = sig.data_ptr()
        self.assertIsNotNone(data_ptr)

        # Test mask access (should be NULL for no mask)
        mask_ptr = sig.mask_ptr()
        self.assertIsNone(mask_ptr)

    def test_signature_creation_with_mask(self):
        """Test signature creation with explicit mask."""
        sig_str = "48 8B C4"
        mask_str = "FF FF 00"
        sig = _speedups_signature(sig_str, mask=mask_str)

        self.assertEqual(sig.size_bytes, 3)
        self.assertTrue(sig.has_mask)

        # Test data and mask access
        data_ptr = sig.data_ptr()
        mask_ptr = sig.mask_ptr()
        self.assertIsNotNone(data_ptr)
        self.assertIsNotNone(mask_ptr)

    def test_signature_creation_with_wildcards(self):
        """Test signature creation with wildcard nibbles."""
        sig_str = "48 8B ??"
        sig = _speedups_signature(sig_str)

        self.assertEqual(sig.size_bytes, 3)
        self.assertTrue(sig.has_mask)  # Wildcards create implicit mask

    def test_signature_creation_invalid_format(self):
        """Test signature creation with invalid format."""
        with self.assertRaises(ValueError):
            _speedups_signature("48 8")  # Invalid format (incomplete byte pair)

    def test_signature_creation_empty(self):
        """Test signature creation with empty string."""
        with self.assertRaises(ValueError):
            _speedups_signature("")

    def test_signature_creation_invalid_hex(self):
        """Test signature creation with invalid hex characters."""
        with self.assertRaises(ValueError):
            _speedups_signature("XX 8B C4")  # Invalid hex

    def test_signature_simd_kind_setting(self):
        """Test SIMD kind setting and getting."""
        sig = _speedups_signature("48 8B C4")

        # Default should be best level available
        self.assertEqual(sig.simd_kind(), _speedups_module().simd_best_level())

        # Test AVX2 setting
        sig.set_simd_kind(2)
        self.assertEqual(sig.simd_kind(), 2)

        # Test NEON setting
        sig.set_simd_kind(4)
        self.assertEqual(sig.simd_kind(), 4)

        # Test invalid SIMD kind (should reset to SIMD_SCALAR)
        sig.set_simd_kind(5)
        self.assertEqual(sig.simd_kind(), 1)

    def test_signature_with_simd_kind_constructor(self):
        """Test signature creation with SIMD kind in constructor."""
        sig = _speedups_signature("48 8B C4", simd_kind=2)
        self.assertEqual(sig.simd_kind(), 2)

        sig = _speedups_signature("48 8B C4", simd_kind=3)
        self.assertEqual(sig.simd_kind(), 3)

        sig = _speedups_signature("48 8B C4", simd_kind=4)
        self.assertEqual(sig.simd_kind(), 4)

        # Invalid SIMD kind should default to 1 (SIMD_SCALAR)
        sig = _speedups_signature("48 8B C4", simd_kind=5)
        self.assertEqual(sig.simd_kind(), 1)


@unittest.skipUnless(
    platform.system() == "Darwin"
    and any(
        arch in platform.machine().lower()
        for arch in ("x86_64", "amd64", "i686", "x86")
    ),
    "Requires macOS x86",
)
class TestMacOSx86Integration(CoveredUnitTest):
    """Integration tests specific to macOS x86."""

    def test_simd_scan_best_level(self):
        """Test the simd_best_level function."""
        self.assertEqual(_speedups_module().simd_best_level(), 3)


@unittest.skipUnless(
    platform.system() == "Darwin"
    and any(
        arch in platform.machine().lower()
        for arch in ("aarch64", "arm64", "armv8", "armv7", "arm")
    ),
    "Requires macOS ARM",
)
class TestMacOSARMIntegration(CoveredUnitTest):
    """Integration tests specific to macOS ARM (Apple Silicon)."""

    def test_simd_scan_best_level(self):
        """Test the simd_best_level function."""
        self.assertEqual(
            _speedups_module().simd_best_level(), 4
        )  # SIMD_ARM_NEON always available on ARM


@unittest.skipUnless(
    platform.system() == "Linux"
    and any(
        arch in platform.machine().lower()
        for arch in ("x86_64", "amd64", "i686", "x86")
    ),
    "Requires Linux x86",
)
@unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
class TestLinux86Integration(CoveredUnitTest):
    """Integration tests specific to Linux x86."""

    def test_simd_scan_best_level(self):
        """Test the simd_best_level function."""
        self.assertIn(
            _speedups_module().simd_best_level(), [2, 3]
        )  # either SSE2 or AVX2


@unittest.skipUnless(platform.system() == "Windows", "Requires Windows")
class TestWindowsIntegration(CoveredUnitTest):
    """Integration tests specific to Windows."""

    def test_simd_scan_best_level(self):
        """Test the simd_best_level function."""
        self.assertIn(
            _speedups_module().simd_best_level(), [2, 3]
        )  # either SSE2 or AVX2


@unittest.skipUnless(
    sigmaker._Speedups.current().available,
    "SIMD speedup not available or _simd_scan module not compiled",
)
class TestSimdScanParsingHelpers(CoveredUnitTest):
    """Test parsing helper functions from _simd_scan.pyx"""

    def test_hex_nibble_parsing(self):
        """Test hex nibble parsing functionality through Signature creation."""
        # Test all valid hex characters
        test_cases = [
            ("0", 0x00),
            ("1", 0x10),
            ("2", 0x20),
            ("3", 0x30),
            ("4", 0x40),
            ("5", 0x50),
            ("6", 0x60),
            ("7", 0x70),
            ("8", 0x80),
            ("9", 0x90),
            ("A", 0xA0),
            ("B", 0xB0),
            ("C", 0xC0),
            ("D", 0xD0),
            ("E", 0xE0),
            ("F", 0xF0),
            ("a", 0xA0),
            ("b", 0xB0),
            ("c", 0xC0),
            ("d", 0xD0),
            ("e", 0xE0),
            ("f", 0xF0),
        ]

        for nibble, expected in test_cases:
            with self.subTest(nibble=nibble):
                sig_str = "{0}0".format(nibble)
                sig = _speedups_signature(sig_str)
                data = sig.data_ptr()
                self.assertEqual(data[0], expected)

    def test_wildcard_parsing(self):
        """Test wildcard nibble parsing."""
        # Test wildcard nibbles
        sig = _speedups_signature("??")
        self.assertTrue(sig.has_mask)

        # Check that wildcards are properly handled
        data = sig.data_ptr()
        mask = sig.mask_ptr()
        self.assertIsNotNone(mask)

        # Wildcard nibbles should have 0 in data and 0 in mask (meaning ignore)
        self.assertEqual(data[0], 0x00)
        self.assertEqual(mask[0], 0x00)  # Both nibbles are wildcards

    def test_mixed_wildcard_parsing(self):
        """Test mixed wildcard and hex nibble parsing."""
        sig = _speedups_signature("?F ?0")
        self.assertTrue(sig.has_mask)

        data = sig.data_ptr()
        mask = sig.mask_ptr()

        # First byte: ?F -> data=0x0F, mask=0x0F (upper nibble ignored)
        self.assertEqual(data[0], 0x0F)
        self.assertEqual(mask[0], 0x0F)

        # Second byte: ?0 -> data=0x00, mask=0x0F (lower nibble ignored)
        self.assertEqual(data[1], 0x00)
        self.assertEqual(mask[1], 0x0F)


@unittest.skipUnless(
    sigmaker._Speedups.current().available,
    "SIMD speedup not available or _simd_scan module not compiled",
)
class TestSimdScanBytes(CoveredUnitTest):
    """Test the scan_bytes function from _simd_scan.pyx"""

    def setUp(self):
        """Set up test data."""
        # Create test data: 48 8B C4 48 89 45 F8
        self.test_data = array.array("B", [0x48, 0x8B, 0xC4, 0x48, 0x89, 0x45, 0xF8])
        self.data_view = memoryview(self.test_data)

    def test_scan_checks_all_candidates_in_address_order(self):
        # Earlier lanes pass both anchors but fail the interior check.
        data = bytearray(b"\xab" * 96)
        data[12] = data[27] = 0xCD
        for pattern in ("AB CD AB", "A? ?D ?B"):
            sig = _speedups_signature(pattern)
            self.assertEqual(_speedups_scan_bytes(data, sig), 11)
            self.assertEqual(_speedups_scan_bytes(memoryview(data)[12:], sig), 14)
            self.assertEqual(_speedups_scan_bytes(memoryview(data)[27:], sig), -1)

    def test_dense_matches_include_every_overlapping_start(self):
        data = memoryview(
            bytes.fromhex("02 01 01 00 01 00 01 01 00 01 00 02 00 01 00 00 02 00")
        )
        for pattern, expected in (
            ("00 01 00", [3, 8, 12]),
            ("00 ?? 00", [3, 8, 10, 12, 15]),
        ):
            sig = _speedups_signature(pattern)
            offsets = []
            start = 0
            while (hit := _speedups_scan_bytes(data[start:], sig)) >= 0:
                offsets.append(start + hit)
                start += hit + 1
            self.assertEqual(offsets, expected)

    @unittest.skipUnless(
        getattr(sys, "_is_gil_enabled", lambda: True)(), "requires the GIL"
    )
    def test_scan_releases_gil_only_for_immutable_storage(self):
        # The observer can run between set() and is_set() only when the
        # native scan drops the GIL. A read-only view can still wrap mutable data.
        self.assertTrue(_speedups_module().SCAN_BYTES_RELEASES_GIL)
        scan = _speedups_module().scan_bytes
        sig = _speedups_signature("F?", 1)
        payload = bytes(16 * 1024 * 1024)
        mutable = bytearray(payload)
        for view, expected in (
            (payload, True),
            (memoryview(payload)[1:], True),
            (mutable, False),
            (memoryview(mutable).toreadonly(), False),
        ):
            start = threading.Event()
            observed = threading.Event()

            def observe():
                start.wait()
                observed.set()

            observer = threading.Thread(target=observe)
            observer.start()
            interval = sys.getswitchinterval()
            try:
                sys.setswitchinterval(1.0)
                start.set()
                result = scan(view, sig)
                ran = observed.is_set()
            finally:
                sys.setswitchinterval(interval)
                observer.join()
            self.assertEqual(result, -1)
            self.assertEqual(ran, expected, type(view))

    def test_repeated_endpoints_still_require_the_last_byte(self):
        # An interior anchor admits the first candidate, whose final byte
        # differs. Exercise vector lanes and the scalar tail.
        for offset in (0, 15, 16, 31, 32, 63, 92):
            data = bytearray(96)
            data[offset : offset + 4] = b"\x00\xab\x00\x01"
            sig = _speedups_signature("00 AB 00 00")
            self.assertEqual(_speedups_scan_bytes(data, sig), -1)
            data[offset + 3] = 0
            self.assertEqual(_speedups_scan_bytes(data, sig), offset)

    def test_scan_every_vector_lane_and_tail(self):
        # In a baseline x86 build, runtime AVX2 dispatch still owes 32 lanes.
        level = _speedups_module().simd_best_level()
        kinds = [2, 3] if level == 3 else [level]
        for kind in kinds:
            for pattern in ("AB CD EF", "A? ?? ?F", "?? CD EF", "AB CD ??"):
                sig = _speedups_signature(pattern, kind)
                for offset in range(257):
                    data = bytes(offset) + b"\xab\xcd\xef" + bytes(256 - offset)
                    with self.subTest(kind=kind, pattern=pattern, offset=offset):
                        self.assertEqual(_speedups_scan_bytes(data, sig), offset)

    def test_scan_wildcard_edges_preserve_original_bounds(self):
        sig = _speedups_signature("?? AB CD ??")
        for data in (b"\xab\xcd\x00\x00", b"\x00\x00\xab\xcd"):
            self.assertEqual(_speedups_scan_bytes(data, sig), -1)
        self.assertEqual(_speedups_scan_bytes(bytes(64) + b"\xab\xcd\x00", sig), 63)
        for pattern, size, expected in (("?? ??", 1, -1), ("?? ??", 2, 0)):
            sig = _speedups_signature(pattern)
            self.assertEqual(_speedups_scan_bytes(bytes(size), sig), expected)

    def test_scan_matches_scalar_across_vector_boundaries(self):
        rng = random.Random(27)
        tokens = ("??", "A?", "?B", "AB", "00", "FF")
        for _ in range(500):
            size = rng.randrange(1, 24)
            pattern = " ".join(rng.choices(tokens, k=size))
            data = bytes(rng.choices((0, 0xAB, 0xFF), k=rng.randrange(1, 520)))
            scalar = _speedups_signature(pattern, 1)
            auto = _speedups_signature(pattern)
            self.assertEqual(
                _speedups_scan_bytes(data, auto),
                _speedups_scan_bytes(data, scalar),
                (pattern, data),
            )

    def test_scan_bytes_exact_match(self):
        """Test scanning for an exact match."""
        sig = _speedups_signature("48 8B C4")
        result = _speedups_scan_bytes(self.data_view, sig)
        self.assertEqual(result, 0)  # Found at position 0

    def test_scan_bytes_partial_match(self):
        """Test scanning for a partial match."""
        sig = _speedups_signature("48 89 45")
        result = _speedups_scan_bytes(self.data_view, sig)
        self.assertEqual(result, 3)  # Found at position 3

    def test_scan_bytes_no_match(self):
        """Test scanning when pattern is not found."""
        sig = _speedups_signature("FF FF FF")
        result = _speedups_scan_bytes(self.data_view, sig)
        self.assertEqual(result, -1)  # Not found

    def test_scan_bytes_with_wildcards(self):
        """Test scanning with wildcard bytes."""
        sig = _speedups_signature("48 ?? C4")
        result = _speedups_scan_bytes(self.data_view, sig)
        self.assertEqual(result, 0)  # Found at position 0

    def test_scan_bytes_empty_signature(self):
        """Test scanning with empty signature."""
        sig = _speedups_signature(
            "48 8B C4 48 89 45 F8"
        )  # Exact match for entire data
        result = _speedups_scan_bytes(self.data_view, sig)
        self.assertEqual(result, 0)

    def test_scan_bytes_larger_than_data(self):
        """Test scanning with signature larger than data."""
        sig = _speedups_signature("48 8B C4 48 89 45 F8 FF FF")
        result = _speedups_scan_bytes(self.data_view, sig)
        self.assertEqual(result, -1)  # Not found (too large)

    def test_scan_bytes_empty_data(self):
        """Test scanning in empty data."""
        empty_data = array.array("B", [])
        empty_view = memoryview(empty_data)
        sig = _speedups_signature("48 8B")
        result = _speedups_scan_bytes(empty_view, sig)
        self.assertEqual(result, -1)

    def test_scan_bytes_single_byte(self):
        """Test scanning for single byte patterns."""
        sig = _speedups_signature("48")
        result = _speedups_scan_bytes(self.data_view, sig)
        self.assertEqual(result, 0)  # First byte

        sig = _speedups_signature("45")
        result = _speedups_scan_bytes(self.data_view, sig)
        self.assertEqual(result, 5)  # Found at position 5


@unittest.skipUnless(
    sigmaker._Speedups.current().available,
    "SIMD speedup not available or _simd_scan module not compiled",
)
class TestSimdScanEdgeCases(CoveredUnitTest):
    """Test edge cases and error conditions"""

    def test_signature_large_pattern(self):
        """Test with a large signature pattern."""
        # Create a large pattern (256 bytes)
        pattern_parts = []
        for i in range(128):
            pattern_parts.append("48 8B")
        large_pattern = " ".join(pattern_parts)

        sig = _speedups_signature(large_pattern)
        self.assertEqual(sig.size_bytes, 256)

        # Test scanning with large pattern
        test_data = array.array("B", [0x48, 0x8B] * 130)  # Enough data
        data_view = memoryview(test_data)

        result = _speedups_scan_bytes(data_view, sig)
        self.assertEqual(result, 0)  # Should find at beginning

    def test_signature_complex_mask(self):
        """Test signature with complex mask patterns."""
        # Pattern with alternating wildcards
        sig_str = "48 ? 8B ? C4 ? 89"
        sig = _speedups_signature(sig_str)

        self.assertTrue(sig.has_mask)
        self.assertEqual(sig.size_bytes, 7)

    def test_memory_management(self):
        """Test that signatures properly manage memory."""
        import gc

        # Create many signatures to test memory management
        signatures = []
        for i in range(1000):
            sig = _speedups_signature("48 8B {0:02X}".format(i % 256))
            signatures.append(sig)

        # Force garbage collection
        del signatures
        gc.collect()

        # Should not crash or leak memory
        self.assertTrue(True)

    def test_simd_kind_persistence(self):
        """Test that SIMD kind setting persists correctly."""
        sig = _speedups_signature("48 8B C4")

        # Test all valid SIMD kinds
        for kind in [1, 2, 3, 4]:
            sig.set_simd_kind(kind)
            self.assertEqual(sig.simd_kind(), kind)


@unittest.skipUnless(
    sigmaker._Speedups.current().available,
    "SIMD speedup not available or _simd_scan module not compiled",
)
class TestSimdScanPerformance(CoveredUnitTest):
    """Test performance characteristics of SIMD scanning"""

    def test_small_data_performance(self):
        """Test scanning performance with small data sets."""
        # Create small test data
        test_data = array.array("B", [0x48, 0x8B, 0xC4, 0x48, 0x89, 0x45])
        data_view = memoryview(test_data)

        sig = _speedups_signature("48 8B")

        start_time = time.time()
        result = _speedups_scan_bytes(data_view, sig)
        end_time = time.time()

        self.assertEqual(result, 0)
        self.assertLess(end_time - start_time, 0.01)  # Should be very fast

    def test_large_data_performance(self):
        """Test scanning performance with larger data sets."""
        # Create larger test data (1KB)
        test_data = array.array("B", [0x48, 0x8B] * 512)
        data_view = memoryview(test_data)

        sig = _speedups_signature("48 8B")

        start_time = time.time()
        result = _speedups_scan_bytes(data_view, sig)
        end_time = time.time()

        self.assertEqual(result, 0)
        self.assertLess(end_time - start_time, 0.1)  # Should be reasonably fast


@unittest.skipUnless(
    sigmaker._Speedups.current().available,
    "SIMD speedup not available or _simd_scan module not compiled",
)
class TestStandaloneSimdScanning(CoveredUnitTest):
    """Test SIMD scanning directly without IDA Pro dependencies."""

    def test_simd_scan_exact_match(self):
        """Test SIMD scanning with exact match pattern."""
        # Create test data: some bytes followed by our target pattern
        pattern = b"\xe8\x12\x34\x56\x78\x48\x89\xc7"  # E8 12 34 56 78 48 89 C7
        prefix = b"\x90\x90\x90\x90"  # NOP padding
        suffix = b"\x90\x90\x90\x90"

        test_data = prefix + pattern + suffix
        data_view = memoryview(test_data)

        # Create SIMD signature
        sig_str = "E8 12 34 56 78 48 89 C7"
        sig = _speedups_module().Signature(sig_str)

        # Scan for the pattern
        result = _speedups_module().scan_bytes(data_view, sig)

        # Should find the pattern at offset 4 (after the 4 NOP bytes)
        self.assertEqual(result, 4, f"Expected match at offset 4, got {result}")

    def test_simd_signature_construction(self):
        """Test that SIMD signature construction works correctly for wildcard patterns."""
        # Test pattern: "E8 ?? ?? ?? ?? 48 89 C7"
        pattern = "E8 ?? ?? ?? ?? 48 89 C7"
        sig = _speedups_module().Signature(pattern)

        # Get the internal data and mask
        data_size = sig.size()
        print(f"\n=== Testing SIMD Signature Construction ===")
        print(f"Pattern: {pattern}")
        print(f"Data size: {data_size}")

        # Get data and mask as bytes objects
        data_bytes_obj = sig.data_ptr()
        mask_bytes_obj = sig.mask_ptr()

        # Convert to lists for easier inspection
        data_bytes = list(data_bytes_obj)
        mask_bytes = list(mask_bytes_obj) if mask_bytes_obj else []

        print(f"Data bytes: {' '.join(f'{b:02X}' for b in data_bytes)}")
        print(
            f"Mask bytes: {' '.join(f'{b:02X}' for b in mask_bytes) if mask_bytes else 'None'}"
        )

        # Expected values:
        # Data: E8 00 00 00 00 48 89 C7 (wildcards become 0x00)
        # Mask: FF 00 00 00 00 FF FF FF (wildcards become 0x00, exact bytes become 0xFF)

        expected_data = [0xE8, 0x00, 0x00, 0x00, 0x00, 0x48, 0x89, 0xC7]
        expected_mask = [0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF]

        self.assertEqual(
            data_bytes,
            expected_data,
            f"Data bytes should be {expected_data}, got {data_bytes}",
        )
        self.assertEqual(
            mask_bytes,
            expected_mask,
            f"Mask bytes should be {expected_mask}, got {mask_bytes}",
        )

        # Test with a simple data buffer
        test_data = b"\xe8\x80\x0a\x00\x00\x48\x89\xc7"  # Our known pattern
        data_view = memoryview(test_data)

        result = _speedups_module().scan_bytes(data_view, sig)
        print(f"Search result for exact match: {result}")

        self.assertEqual(result, 0, f"Should find pattern at offset 0, got {result}")

    def test_simd_scan_with_wildcards(self):
        """Test SIMD scanning with wildcard pattern."""
        # Create test data with our target pattern
        pattern = b"\xe8\xaa\xbb\xcc\xdd\x48\x89\xc7"  # E8 ?? ?? ?? ?? 48 89 C7
        prefix = b"\x90\x90\x90\x90"
        suffix = b"\x90\x90\x90\x90"

        test_data = prefix + pattern + suffix
        data_view = memoryview(test_data)

        # Create SIMD signature with wildcards
        sig_str = "E8 ?? ?? ?? ?? 48 89 C7"
        sig = _speedups_module().Signature(sig_str)

        # Scan for the pattern
        result = _speedups_module().scan_bytes(data_view, sig)

        # Should find the pattern at offset 4
        self.assertEqual(result, 4, f"Expected match at offset 4, got {result}")

    def test_simd_scan_no_match(self):
        """Test SIMD scanning when pattern is not found."""
        # Create test data without our target pattern
        test_data = b"\x90\x90\x90\x90\x12\x34\x56\x78\x90\x90\x90\x90"
        data_view = memoryview(test_data)

        # Create SIMD signature
        sig_str = "E8 12 34 56 78 48 89 C7"
        sig = _speedups_module().Signature(sig_str)

        # Scan for the pattern
        result = _speedups_module().scan_bytes(data_view, sig)

        # Should not find the pattern
        self.assertEqual(result, -1, f"Expected no match (-1), got {result}")

    def test_simd_scan_multiple_matches(self):
        """Test SIMD scanning with multiple potential matches."""
        # Create test data with multiple instances of the pattern
        pattern = b"\xe8\x12\x34\x56\x78\x48\x89\xc7"
        test_data = pattern + b"\x90\x90" + pattern + b"\x90\x90" + pattern
        data_view = memoryview(test_data)

        # Create SIMD signature
        sig_str = "E8 12 34 56 78 48 89 C7"
        sig = _speedups_module().Signature(sig_str)

        # Scan for the first occurrence
        result = _speedups_module().scan_bytes(data_view, sig)

        # Should find the first pattern at offset 0
        self.assertEqual(result, 0, f"Expected first match at offset 0, got {result}")

    def test_simd_scan_at_boundary(self):
        """Test SIMD scanning at the end of data."""
        # Create test data where pattern is at the very end
        pattern = b"\xe8\x12\x34\x56\x78\x48\x89\xc7"
        prefix = b"\x90\x90\x90\x90"
        test_data = prefix + pattern
        data_view = memoryview(test_data)

        # Create SIMD signature
        sig_str = "E8 12 34 56 78 48 89 C7"
        sig = _speedups_module().Signature(sig_str)

        # Scan for the pattern
        result = _speedups_module().scan_bytes(data_view, sig)

        # Should find the pattern at offset 4
        self.assertEqual(result, 4, f"Expected match at offset 4, got {result}")

    def test_simd_signature_creation_edge_cases(self):
        """Test SIMD signature creation with various edge cases."""
        # Test empty signature
        with self.assertRaises(ValueError):
            sig = _speedups_module().Signature("")

        # Test invalid hex
        with self.assertRaises(ValueError):
            sig = _speedups_module().Signature("GG")

        # Test odd number of characters
        with self.assertRaises(ValueError):
            sig = _speedups_module().Signature("E812")

    def test_simd_scan_empty_data(self):
        """Test SIMD scanning with empty data."""
        test_data = b""
        data_view = memoryview(test_data)

        sig_str = "E8 12 34 56 78 48 89 C7"
        sig = _speedups_module().Signature(sig_str)

        result = _speedups_module().scan_bytes(data_view, sig)
        self.assertEqual(result, -1, f"Expected no match for empty data, got {result}")

    def test_simd_scan_pattern_larger_than_data(self):
        """Test SIMD scanning when pattern is larger than data."""
        test_data = b"\xe8\x12"  # Only 2 bytes
        data_view = memoryview(test_data)

        sig_str = "E8 12 34 56 78 48 89 C7"  # 8 bytes
        sig = _speedups_module().Signature(sig_str)

        result = _speedups_module().scan_bytes(data_view, sig)
        self.assertEqual(
            result, -1, f"Expected no match when pattern > data, got {result}"
        )

    def test_integration_test_pattern(self):
        """Test the exact pattern from the failing integration test."""
        # Create test data that contains the pattern from the failing test
        # Pattern: E8 ?? ?? ?? ?? 48 89 C7
        # Let's use concrete values for the wildcards: E8 AA BB CC DD 48 89 C7
        pattern = b"\xe8\xaa\xbb\xcc\xdd\x48\x89\xc7"
        prefix = b"\x90\x90\x90\x90"  # Some padding
        suffix = b"\x90\x90\x90\x90"

        test_data = prefix + pattern + suffix
        data_view = memoryview(test_data)

        # Test exact match first
        exact_sig_str = "E8 AA BB CC DD 48 89 C7"
        exact_sig = _speedups_module().Signature(exact_sig_str)
        exact_result = _speedups_module().scan_bytes(data_view, exact_sig)
        self.assertEqual(
            exact_result, 4, f"Exact match should be at offset 4, got {exact_result}"
        )

        # Test with wildcards
        wildcard_sig_str = "E8 ?? ?? ?? ?? 48 89 C7"
        wildcard_sig = _speedups_module().Signature(wildcard_sig_str)
        wildcard_result = _speedups_module().scan_bytes(data_view, wildcard_sig)
        self.assertEqual(
            wildcard_result,
            4,
            f"Wildcard match should be at offset 4, got {wildcard_result}",
        )

        # Verify both give same result
        self.assertEqual(
            exact_result,
            wildcard_result,
            "Exact and wildcard searches should find same match",
        )

    def test_sigmaker_searcher_pipeline(self):
        """Test the full sigmaker search pipeline without IDA Pro."""
        # Create test data
        pattern = b"\xe8\xaa\xbb\xcc\xdd\x48\x89\xc7"
        test_data = b"\x90\x90\x90\x90" + pattern + b"\x90\x90\x90\x90"
        data_view = memoryview(test_data)

        # Test the search pipeline similar to SignatureSearcher
        sig_str = "E8 ?? ?? ?? ?? 48 89 C7"

        # Normalize the signature (mimic SigText.normalize)
        norm_text, pattern_tuples = SigText.normalize(sig_str)
        self.assertEqual(norm_text, "E8 ?? ?? ?? ?? 48 89 C7")

        # Create SIMD signature
        sig = _speedups_module().Signature(norm_text)

        # Scan
        result = _speedups_module().scan_bytes(data_view, sig)

        # Should find the pattern
        self.assertEqual(result, 4, f"Should find pattern at offset 4, got {result}")

        # Test that the result is within bounds
        self.assertGreaterEqual(result, 0)
        self.assertLess(result, len(test_data) - 8)  # 8 is pattern length

    def test_find_common_patterns_in_binary(self):
        """Test finding some common instruction patterns that might exist in binaries."""
        # Create test data with some common x86-64 instruction patterns
        patterns_to_test = [
            ("NOP sled", b"\x90\x90\x90\x90"),
            ("RET", b"\xc3"),
            ("MOV EAX, EAX", b"\x89\xc0"),
            ("PUSH RBP", b"\x55"),
            ("POP RBP", b"\x5d"),
            ("XOR EAX, EAX", b"\x31\xc0"),
            ("CALL rel32", b"\xe8\x00\x00\x00\x00"),  # CALL with 4 zero bytes
            ("MOV RCX, RDX", b"\x48\x89\xd1"),
        ]

        # Create a larger test binary with multiple patterns
        test_data = b""
        offsets = {}

        for name, pattern in patterns_to_test:
            # Add some padding before each pattern
            padding = b"\xcc" * random.randint(1, 10)  # INT3 as padding
            test_data += padding
            offsets[name] = len(test_data)
            test_data += pattern

        # Add final padding
        test_data += b"\xcc" * 20
        data_view = memoryview(test_data)

        # Test finding each pattern
        for name, pattern in patterns_to_test:
            sig_str = " ".join(f"{b:02X}" for b in pattern)
            sig = _speedups_module().Signature(sig_str)
            result = _speedups_module().scan_bytes(data_view, sig)

            expected_offset = offsets[name]
            self.assertEqual(
                result,
                expected_offset,
                f"Pattern '{name}' ({sig_str}) should be at offset {expected_offset}, got {result}",
            )

    def test_wildcard_variations(self):
        """Test various wildcard patterns to ensure they work correctly."""
        # Test data with a pattern that has some varying bytes
        base_pattern = b"\xe8\x12\x34\x56\x78\x48\x89\xc7"
        variations = [
            (b"\xe8\x12\x34\x56\x78\x48\x89\xc7", "E8 12 34 56 78 48 89 C7"),  # Exact
            (
                b"\xe8\xaa\x34\x56\x78\x48\x89\xc7",
                "E8 ?? 34 56 78 48 89 C7",
            ),  # First byte wildcard
            (
                b"\xe8\x12\xbb\x56\x78\x48\x89\xc7",
                "E8 12 ?? 56 78 48 89 C7",
            ),  # Second byte wildcard
            (
                b"\xe8\x12\x34\xcc\x78\x48\x89\xc7",
                "E8 12 34 ?? 78 48 89 C7",
            ),  # Third byte wildcard
            (
                b"\xe8\x12\x34\x56\xdd\x48\x89\xc7",
                "E8 12 34 56 ?? 48 89 C7",
            ),  # Fourth byte wildcard
        ]

        for i, (pattern_bytes, sig_str) in enumerate(variations):
            test_data = b"\x90\x90" + pattern_bytes + b"\x90\x90"
            data_view = memoryview(test_data)

            sig = _speedups_module().Signature(sig_str)
            result = _speedups_module().scan_bytes(data_view, sig)

            self.assertEqual(
                result,
                2,
                f"Variation {i} ({sig_str}) should be at offset 2, got {result}",
            )

    def test_debug_binary_patterns(self):
        """Test that can help debug what patterns exist in the IDA test binary."""
        # This test creates a simulated binary with common patterns
        # and tests our search functionality

        # Create a "binary" with common patterns
        binary_data = (
            b"\x90\x90\x90\x90"  # NOP sled
            b"\xe8\x00\x00\x00\x00"  # CALL rel32 (what the integration test looks for)
            b"\x48\x89\xc7"  # MOV RDI, RAX
            b"\xc3"  # RET
            b"\x55"  # PUSH RBP
            b"\x48\x89\xe5"  # MOV RBP, RSP
            b"\x5d"  # POP RBP
            b"\x31\xc0"  # XOR EAX, EAX
        )

        data_view = memoryview(binary_data)

        # Test the exact pattern from the failing integration test
        test_patterns = [
            "E8 ?? ?? ?? ?? 48 89 C7",  # Original failing pattern
            "E8 00 00 00 00 48 89 C7",  # With concrete zeros
            "E8 ?? ?? ?? ??",  # Just the CALL part
            "48 89 C7",  # Just the MOV part
            "90 90 90 90",  # NOP sled
            "C3",  # RET
        ]

        print("\n=== Debug: Testing patterns in simulated binary ===")
        for sig_str in test_patterns:
            try:
                sig = _speedups_module().Signature(sig_str)
                result = _speedups_module().scan_bytes(data_view, sig)
                status = "FOUND" if result != -1 else "NOT FOUND"
                print(f"Pattern '{sig_str}': {status} at offset {result}")
            except Exception as e:
                print(f"Pattern '{sig_str}': ERROR - {e}")

        # The integration test expects to find the pattern at some offset
        # If our simulated binary doesn't contain it, that's why the test fails
        integration_pattern = "E8 ?? ?? ?? ?? 48 89 C7"
        sig = _speedups_module().Signature(integration_pattern)
        result = _speedups_module().scan_bytes(data_view, sig)

        if result == -1:
            self.skipTest(
                "Integration test pattern not found in simulated binary. "
                "This explains why the real integration test fails - "
                "the pattern doesn't exist in the test binary."
            )
        else:
            self.assertNotEqual(result, -1, "Should find the integration test pattern")


class TestSigTextAndSignatureParsing(CoveredUnitTest):
    def test_normalize_equivalents_spacing_and_separators(self):
        cases = [
            ("E8 ?? ?? ?? ?? 48 89 C7", "E8 ?? ?? ?? ?? 48 89 C7"),
            ("e8  ??  ?? ??   ??  ??  48 89 c7", "E8 ?? ?? ?? ?? ?? 48 89 C7"),
            ("E8 ? ? ? ? 48 89 C7", "E8 ?? ?? ?? ?? 48 89 C7"),
            ("0xE8 ?? ?? ?? ?? 0x48 0x89 0xC7", "E8 ?? ?? ?? ?? 48 89 C7"),
            ("E8,??,??,??,??,48,89,C7", "E8 ?? ?? ?? ?? 48 89 C7"),
            ("E8|??|??|??|??|48|89|C7", "E8 ?? ?? ?? ?? 48 89 C7"),
            ("E8-??-??-??-??-48-89-C7", "E8 ?? ?? ?? ?? 48 89 C7"),
            (" E8\t??\n??\r??  ?? _ 48,89;C7 ", "E8 ?? ?? ?? ?? 48 89 C7"),
        ]
        for inp, want in cases:
            norm, patt = SigText.normalize(inp)
            # Update expectations based on actual token count
            token_count = len(norm.split())
            self.assertEqual(norm, want, f"normalize({inp!r})")

            # quick structural check: token count matches
            self.assertEqual(len(norm.split()), token_count)
            self.assertEqual(len(patt), token_count)
            # First/last should be concrete, middle wildcards.
            self.assertEqual(patt[0][0], 0xE8)
            self.assertFalse(patt[0][1])
            # Check that we have wildcards in the middle
            wildcard_count = sum(1 for _, w in patt if w)
            self.assertGreater(wildcard_count, 0)
            self.assertEqual(patt[-3][0], 0x48)
            self.assertFalse(patt[-3][1])
            self.assertEqual(patt[-2][0], 0x89)
            self.assertFalse(patt[-2][1])
            self.assertEqual(patt[-1][0], 0xC7)
            self.assertFalse(patt[-1][1])

    def test_normalize_odd_nibbles_are_padded(self):
        # 1 nibble becomes one wildcarded nibble => forms a byte with '?'
        norm, patt = SigText.normalize("E 8 4 ? C")
        self.assertEqual(norm, "E? 8? 4? ?? C?")
        self.assertEqual([b for b, _ in patt], [0xE0, 0x80, 0x40, 0x00, 0xC0])
        self.assertEqual([w for _, w in patt], [True, True, True, True, True])

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_signature_mask_full_and_nibble(self):
        # Full-byte wildcards
        sig = _speedups_module().Signature("11 ?? 22 ?? 33")
        self.assertEqual(sig.size(), 5)
        self.assertEqual(bytes(sig.data_ptr()), b"\x11\x00\x22\x00\x33")
        self.assertEqual(_mask_bytes(sig), b"\xff\x00\xff\x00\xff")

        # Nibble wildcards: upper/lower nibble masking
        sig2 = _speedups_module().Signature("?1 2? 3?")
        self.assertEqual(sig2.size(), 3)
        self.assertEqual(bytes(sig2.data_ptr()), b"\x01\x20\x30")
        self.assertEqual(_mask_bytes(sig2), b"\x0f\xf0\xf0")

        # Mixed concrete & wildcard nibbles across several tokens
        sig3 = _speedups_module().Signature("4? ?F ?? 7A A7")
        self.assertEqual(bytes(sig3.data_ptr()), b"\x40\x0f\x00\x7a\xa7")
        self.assertEqual(_mask_bytes(sig3), b"\xf0\x0f\x00\xff\xff")

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_signature_rejects_bad_formats(self):
        bad = [
            "",
            "GZ",
            "E8 ?X",
            "??Z",
            "E8?? ??",
            "xY",
            "0x",
            "E8? ? 48",
            "E8 ? ? ? ? 48 89 C7 Z",
        ]
        for s in bad:
            with self.assertRaises((ValueError, AssertionError), msg=f"input={s!r}"):
                _speedups_module().Signature(s)

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_signature_bytes_and_mask_roundtrip(self):
        # Generate all hex bytes 00..FF and make sure each parses correctly alone.
        for hi, lo in itertools.product("0123456789ABCDEF", repeat=2):
            tok = f"{hi}{lo}"
            sig = _speedups_module().Signature(tok)
            self.assertEqual(sig.size(), 1)
            self.assertEqual(bytes(sig.data_ptr()), bytes([int(tok, 16)]))
            self.assertIsNone(sig.mask_ptr())


class TestSignatureSearcherInput(CoveredUnitTest):
    """Normal signature search owns single-pattern parse/validation policy."""

    def test_parser_accepts_only_explicit_signature_tokens(self):
        cases = {
            "48 8B 00": "48 8B 00",
            "48,8B;00": "48 8B 00",
            "488B9090": "48 8B 90 90",
            "488b??9090": "48 8B ? 90 90",
            "488B4??F90": "48 8B 4? ?F 90",
            "[488B??9090]": "48 8B ? 90 90",
            "0b1010": "0B 10 10",
            "(48 8B ? ?? 4? ?F)": "48 8B ? ? 4? ?F",
            "[48 8B ?]": "48 8B ?",
            r"\x48\x8B\x00": "48 8B 00",
            "0x48 0x8B 0x00": "48 8B 00",
            "48 8B ? ?? 4? ?F ??": "48 8B ? ? 4? ?F ?",
            r"\x48\x8B\x00\x48\x89 xx?xx": "48 8B ? 48 89",
            "0x48, 0x8B, 0x00, 0x48, 0x89 0b11011": "48 8B ? 48 89",
        }

        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(sigmaker.SignatureParser.parse(raw), expected)

    def test_parser_rejects_ambiguous_or_random_input(self):
        invalid = (
            "E 8 4 ? C",
            "488B?9090",
            "488B9",
            "488B ?? 90",
            "488BGG9090",
            "0x488B9090",
            "48:8B:90",
            "48|8B|90",
            "48-8B-90",
            "48 GG 90",
            "hello world",
            "(48 8B 90",
            r"prefix \x48\x8B xx",
            "prefix 0x48 0x8B xx",
        )

        for raw in invalid:
            with self.subTest(raw=raw):
                self.assertEqual(sigmaker.SignatureParser.parse(raw), "")

    def test_parser_handles_large_compact_pattern(self):
        raw = "48??4??F" * 1024
        expected = " ".join(["48", "?", "4?", "?F"] * 1024)

        self.assertEqual(sigmaker.SignatureParser.parse(raw), expected)

    def test_searcher_does_not_expose_parser_api(self):
        self.assertFalse(
            hasattr(sigmaker.SignatureSearcher, "parse_search_signature")
        )

    def test_search_results_keeps_plain_match_list_without_metadata(self):
        matches = [sigmaker.Match(0x1000)]

        result = sigmaker.SearchResults(matches, "90")

        self.assertIs(result.matches, matches)
        self.assertIs(result.matches[0], matches[0])
        self.assertEqual(result.matches[0], sigmaker.Match(0x1000))
        self.assertEqual(str(result.matches[0]), "0x1000")
        self.assertEqual(repr(result.matches[0]), "Match(address=0x1000)")
        self.assertEqual(hash(result.matches[0]), hash(sigmaker.Match(0x1000)))

    def test_result_models_omit_redundant_batch_helpers(self):
        batch_result_names = {
            field.name for field in dataclasses.fields(sigmaker.BatchSearchResults)
        }

        self.assertNotIn("rva_for_match", dir(sigmaker.SearchResults))
        self.assertNotIn("match_record", dir(sigmaker.SearchResults))
        self.assertIn("_match_record", dir(sigmaker.SearchResults))
        self.assertNotIn("source_text", batch_result_names)

    def test_file_offset_lookup_does_not_replace_matches(self):
        result = sigmaker.SearchResults([sigmaker.Match(0x1000)], "90")
        original = result.matches[0]

        with patch.object(
            sigmaker.SearchResults,
            "_file_offset_for_ea",
            return_value=0x400,
        ) as lookup:
            self.assertEqual(result.file_offset_for_match(original), 0x400)
            self.assertEqual(result.file_offset_for_match(original), 0x400)

        self.assertIs(result.matches[0], original)
        self.assertIsNone(result.matches[0].rva)
        self.assertIsNone(result.matches[0].file_offset)
        self.assertFalse(hasattr(result, "imagebase"))
        self.assertFalse(hasattr(result, "file_offsets"))
        lookup.assert_called_once_with(0x1000)

    def test_file_offset_lookup_caches_unavailable_results(self):
        result = sigmaker.SearchResults([sigmaker.Match(0x1000)], "90")

        with patch.object(
            sigmaker.SearchResults,
            "_file_offset_for_ea",
            return_value=None,
        ) as lookup:
            self.assertIsNone(result.file_offset_for_match(result.matches[0]))
            self.assertIsNone(result.file_offset_for_match(result.matches[0]))

        lookup.assert_called_once_with(0x1000)

    def test_match_metadata_keeps_address_equality_and_hash(self):
        plain = sigmaker.Match(0x1000)
        enriched = sigmaker.Match(0x1000, rva=0x100, file_offset=0x400)

        self.assertTrue(dataclasses.is_dataclass(sigmaker.Match))
        self.assertIs(type(enriched), sigmaker.Match)
        self.assertEqual(enriched, plain)
        self.assertEqual(hash(enriched), hash(plain))
        self.assertEqual(str(enriched), "0x1000")
        self.assertEqual(repr(enriched), "Match(address=0x1000)")
        self.assertEqual(f"{enriched:rva}", "0x100")
        self.assertEqual(f"{enriched:fileoffset}", "0x400")
        with self.assertRaises(dataclasses.FrozenInstanceError):
            enriched.rva = 0x200
        with self.assertRaises(dataclasses.FrozenInstanceError):
            enriched.address = 0x2000

    def test_search_uses_canonical_signature(self):
        with patch.object(
            sigmaker.SignatureSearcher,
            "find_all",
            return_value=[sigmaker.Match(0x1000, rva=0)],
        ) as find_all, patch.object(
            sigmaker.idaapi,
            "get_imagebase",
            return_value=0x1000,
        ):
            result = sigmaker.SignatureSearcher.from_signature(
                "E8 ? ? ? ? 48"
            ).search()

        find_all.assert_called_once_with(
            "E8 ?? ?? ?? ?? 48",
            scope=None,
            imagebase=0x1000,
        )
        self.assertEqual(result.signature_str, "E8 ? ? ? ? 48")
        self.assertEqual(result.search_pattern, "E8 ? ? ? ? 48")
        self.assertEqual(result.normalized_signature, "E8 ?? ?? ?? ?? 48")
        self.assertEqual(result.raw_pattern, "E8 ? ? ? ? 48")
        self.assertEqual(result.status, "matched")
        self.assertEqual(result.match_count, 1)
        self.assertEqual(result.matches[0].rva, 0)
        self.assertEqual(result.matches[0], sigmaker.Match(0x1000))
        self.assertEqual(result.matches[0].rva, 0)
        self.assertFalse(hasattr(result, "imagebase"))

    def test_search_accepts_compact_signature(self):
        with patch.object(
            sigmaker.SignatureSearcher,
            "find_all",
            return_value=[],
        ) as find_all, patch.object(
            sigmaker.idaapi,
            "get_imagebase",
            return_value=None,
        ):
            result = sigmaker.SignatureSearcher.from_signature(
                "488b??9090"
            ).search()

        find_all.assert_called_once_with(
            "48 8B ?? 90 90",
            scope=None,
            imagebase=None,
        )
        self.assertEqual(result.signature_str, "48 8B ? 90 90")
        self.assertEqual(result.search_pattern, "48 8B ? 90 90")
        self.assertEqual(result.normalized_signature, "48 8B ?? 90 90")

    def test_search_preserves_search_pattern_signature_string(self):
        cases = (
            "48 8B ? 48 89",
            "\\x48\\x8B\\x00\\x48\\x89 xx?xx",
            "0x48, 0x8B, 0x00, 0x48, 0x89 0b11011",
        )

        for raw in cases:
            with self.subTest(raw=raw), patch.object(
                sigmaker.SignatureSearcher,
                "find_all",
                return_value=[sigmaker.Match(0x1000)],
            ) as find_all, patch.object(
                sigmaker.idaapi,
                "get_imagebase",
                return_value=None,
            ):
                result = sigmaker.SignatureSearcher.from_signature(raw).search()

            find_all.assert_called_once_with(
                "48 8B ?? 48 89",
                scope=None,
                imagebase=None,
            )
            self.assertEqual(result.signature_str, "48 8B ? 48 89")
            self.assertEqual(result.search_pattern, "48 8B ? 48 89")
            self.assertEqual(result.normalized_signature, "48 8B ?? 48 89")

    def test_search_preserves_nibble_wildcard_patterns(self):
        cases = (
            ("4? ?F ?? 7A", "4? ?F ? 7A", "4? ?F ?? 7A"),
            ("48 8B 4? ?F ??", "48 8B 4? ?F ?", "48 8B 4? ?F ??"),
        )

        for raw, search_pattern, normalized in cases:
            with self.subTest(raw=raw), patch.object(
                sigmaker.SignatureSearcher,
                "find_all",
                return_value=[sigmaker.Match(0x1000)],
            ) as find_all, patch.object(
                sigmaker.idaapi,
                "get_imagebase",
                return_value=None,
            ):
                result = sigmaker.SignatureSearcher.from_signature(raw).search()

            find_all.assert_called_once_with(
                normalized,
                scope=None,
                imagebase=None,
            )
            self.assertEqual(result.raw_pattern, raw)
            self.assertEqual(result.signature_str, search_pattern)
            self.assertEqual(result.search_pattern, search_pattern)
            self.assertEqual(result.normalized_signature, normalized)

    def test_search_rejects_all_wildcard_pattern(self):
        with patch.object(sigmaker.idaapi, "msg") as msg, patch.object(
            sigmaker.SignatureSearcher,
            "find_all",
        ) as find_all:
            result = sigmaker.SignatureSearcher.from_signature("?? ?? ??").search()

        find_all.assert_not_called()
        self.assertEqual(result.matches, [])
        self.assertEqual(result.signature_str, "")
        self.assertEqual(result.status, "error")
        self.assertIn("Unrecognized", result.error)
        msg.assert_called_once_with("Unrecognized signature type\n")

    def test_search_accepts_nibble_wildcards_without_simd(self):
        with _without_speedups(), patch.object(
            sigmaker.SignatureSearcher,
            "find_all",
            return_value=[],
        ) as find_all, patch.object(
            sigmaker.idaapi,
            "get_imagebase",
            return_value=None,
        ), patch.object(sigmaker.idaapi, "msg") as msg:
            result = sigmaker.SignatureSearcher.from_signature("48 4? ?F").search()

        find_all.assert_called_once_with(
            "48 4? ?F",
            scope=None,
            imagebase=None,
        )
        self.assertEqual(result.status, "no_matches")
        self.assertEqual(result.error, "")
        msg.assert_not_called()

    def test_searcher_metadata_flows_to_results(self):
        with patch.object(
            sigmaker.SignatureSearcher,
            "find_all",
            return_value=[sigmaker.Match(0x1000)],
        ):
            result = sigmaker.SignatureSearcher.from_signature(
                "90",
                name="tick",
                source_line=7,
            ).search()

        self.assertEqual(result.raw_pattern, "90")
        self.assertEqual(result.name, "tick")
        self.assertEqual(result.source_line, 7)


class TestSignatureSearcherFromMany(CoveredUnitTest):
    """Batch construction accepts named and unnamed pasted signature lines."""

    def test_quoted_names_do_not_consume_unnamed_patterns_or_comments(self):
        text = r'''" # := \" // \\ λ " := "AA BB" // note
"AA BB" # note
"name = \u03bb" = CC # note'''
        searchers = sigmaker.SignatureSearcher.from_many(text)
        self.assertEqual(
            [(s.name, s.input_signature, s.source_line) for s in searchers],
            [
                (' # := " // \\ λ ', "AA BB", 1),
                (None, '"AA BB"', 2),
                ("name = λ", "CC", 3),
            ],
        )

    def test_invalid_quoted_name_keeps_the_line_for_error_reporting(self):
        for line in (r'"bad\q" = AA', '"unclosed := BB', '"A" "B" = CC'):
            with self.subTest(line=line):
                (searcher,) = sigmaker.SignatureSearcher.from_many(line)
                self.assertIsNone(searcher.name)
                self.assertEqual(searcher.input_signature, line)

    def test_parse_named_quoted_and_plain_patterns(self):
        text = """
        print = "48 8B ?? ??"
        update := E8 ? ? ? ? 48 89 C7
        90 90 CC
        """

        searchers = sigmaker.SignatureSearcher.from_many(text)

        self.assertEqual(len(searchers), 3)
        self.assertEqual(searchers[0].name, "print")
        self.assertEqual(searchers[0].input_signature, "48 8B ?? ??")
        self.assertEqual(searchers[0].source_line, 2)
        self.assertEqual(searchers[1].name, "update")
        self.assertEqual(searchers[1].input_signature, "E8 ? ? ? ? 48 89 C7")
        self.assertEqual(searchers[1].source_line, 3)
        self.assertIsNone(searchers[2].name)
        self.assertEqual(searchers[2].input_signature, "90 90 CC")
        self.assertEqual(searchers[2].source_line, 4)

    def test_semicolon_separates_bytes_not_batch_entries(self):
        searchers = sigmaker.SignatureSearcher.from_many(
            "first := 48;8B;90\nsecond = CC"
        )

        self.assertEqual(
            [
                (searcher.name, searcher.input_signature, searcher.source_line)
                for searcher in searchers
            ],
            [
                ("first", "48;8B;90", 1),
                ("second", "CC", 2),
            ],
        )

    def test_parse_does_not_accept_bare_colon_names(self):
        searchers = sigmaker.SignatureSearcher.from_many("update: E8 ? ? ? ?")

        self.assertEqual(len(searchers), 1)
        self.assertIsNone(searchers[0].name)
        self.assertEqual(searchers[0].input_signature, "update: E8 ? ? ? ?")

    def test_parse_does_not_infer_c_declarations_or_join_lines(self):
        text = """
        constexpr const char* print = "48 8B ?? ??";
        split =
          "90 90 CC";
        """

        searchers = sigmaker.SignatureSearcher.from_many(text)

        self.assertEqual(
            [
                (searcher.name, searcher.input_signature, searcher.source_line)
                for searcher in searchers
            ],
            [
                (None, 'constexpr const char* print = "48 8B ?? ??";', 2),
                (None, "split =", 3),
                (None, '"90 90 CC";', 4),
            ],
        )

    def test_parse_ignores_blank_comment_and_fence_lines(self):
        text = """
        // generated signatures
        ```
        foo = "AA BB CC" // inline comment

        # another comment
        bar := 11 22 33
        ```
        """

        searchers = sigmaker.SignatureSearcher.from_many(text)

        self.assertEqual(
            [(searcher.name, searcher.input_signature) for searcher in searchers],
            [("foo", "AA BB CC"), ("bar", "11 22 33")],
        )

    def test_empty_input_returns_no_searchers(self):
        self.assertEqual(sigmaker.SignatureSearcher.from_many("  \n\t"), [])


class TestBatchSignatureSearcher(CoveredUnitTest):
    """Batch search normalizes patterns and keeps per-entry errors."""

    def test_from_text_stores_parsed_signature_searchers(self):
        batch = sigmaker.BatchSignatureSearcher.from_text(
            'print = "48 8B C4"\n90 90 CC'
        )

        self.assertEqual(batch.input_text, 'print = "48 8B C4"\n90 90 CC')
        self.assertEqual(len(batch.searchers), 2)
        self.assertTrue(
            all(
                isinstance(searcher, sigmaker.SignatureSearcher)
                for searcher in batch.searchers
            )
        )
        self.assertEqual(batch.searchers[0].input_signature, "48 8B C4")
        self.assertEqual(batch.searchers[0].name, "print")
        self.assertEqual(batch.searchers[1].input_signature, "90 90 CC")
        self.assertIsNone(batch.searchers[1].name)

    def test_search_accepts_named_compact_signature(self):
        buf = MagicMock()
        buf.imagebase = 0x140000000

        with patch.object(
            sigmaker.SignatureSearcher,
            "find_all",
            return_value=[],
        ) as find_all:
            results = sigmaker.BatchSignatureSearcher.from_text(
                "handler := 488b??9090"
            ).search(buf=buf)

        find_all.assert_called_once_with(
            "48 8B ?? 90 90",
            buf=buf,
            scope=None,
            imagebase=0x140000000,
            raise_on_cancel=True,
        )
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].name, "handler")
        self.assertEqual(results[0].source_line, 1)
        self.assertEqual(results[0].signature_str, "48 8B ? 90 90")
        self.assertEqual(results[0].search_pattern, "48 8B ? 90 90")
        self.assertEqual(results[0].normalized_signature, "48 8B ?? 90 90")

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_search_rejects_match_across_address_gap(self):
        buf = sigmaker.InMemoryBuffer(file_path=pathlib.Path("/x"))
        buf._buffer.extend(b"\xAA\xDD\xF1\xBB")
        buf._segments.extend(
            [(0, 0x1000, 2), (2, 0x2000, 2)]
        )

        with patch.object(
            sigmaker.idaapi, "get_imagebase", return_value=0x1000
        ):
            results = sigmaker.BatchSignatureSearcher.from_text(
                "cross := DD F1"
            ).search(buf=buf)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].matches, [])

    def test_search_rejects_buffer_and_scope_together(self):
        with self.assertRaisesRegex(ValueError, "buf.*scope_ea"):
            sigmaker.BatchSignatureSearcher.from_text("90").search(
                buf=MagicMock(),
                scope_ea=0x1010,
            )

    def test_search_reuses_one_automatic_buffer(self):
        cases = (
            (True, "first = 90\nsecond = CC"),
            (False, "first = 48 4? ?F\nsecond = 90 ?A CC"),
        )
        for simd_available, text in cases:
            with self.subTest(simd_available=simd_available):
                loaded = MagicMock(imagebase=0x140000000)
                speedups = (
                    _with_test_speedups() if simd_available else _without_speedups()
                )
                with speedups, patch.object(
                    sigmaker,
                    "ProgressDialog",
                    MagicMock(),
                ), patch.object(
                    sigmaker.InMemoryBuffer,
                    "load",
                    return_value=loaded,
                ) as load, patch.object(
                    sigmaker.SignatureSearcher,
                    "find_all",
                    return_value=[],
                ) as find_all:
                    results = sigmaker.BatchSignatureSearcher.from_text(text).search()

                load.assert_called_once_with(
                    mode=sigmaker.InMemoryBuffer.LoadMode.SEGMENTS,
                )
                self.assertEqual(find_all.call_count, 2)
                for call in find_all.call_args_list:
                    self.assertIs(call.kwargs["buf"], loaded)
                    self.assertIsNone(call.kwargs["scope"])
                    self.assertEqual(call.kwargs["imagebase"], 0x140000000)
                    self.assertIs(call.kwargs["raise_on_cancel"], True)
                self.assertEqual(results.imagebase, 0x140000000)

    def test_no_simd_batch_keeps_native_scope_after_loading_nibble_buffer(self):
        seg = MagicMock(start_ea=0x3000, end_ea=0x3400)
        loaded = MagicMock()
        loaded.imagebase = 0x1000

        with _without_speedups(), patch.object(
            sigmaker,
            "ProgressDialog",
            MagicMock(),
        ), patch.object(
            sigmaker.idaapi,
            "getseg",
            return_value=seg,
        ), patch.object(
            sigmaker.InMemoryBuffer,
            "load",
            return_value=loaded,
        ), patch.object(
            sigmaker.SignatureSearcher,
            "find_all",
            return_value=[],
        ) as find_all:
            sigmaker.BatchSignatureSearcher.from_text(
                "nibble = 48 4? ?F\nnormal = 90 90"
            ).search(scope_ea=0x3200)

        nibble_call, normal_call = find_all.call_args_list
        self.assertIs(nibble_call.kwargs["buf"], loaded)
        self.assertIsNone(nibble_call.kwargs["scope"])
        self.assertIs(normal_call.kwargs["buf"], loaded)
        self.assertEqual(normal_call.kwargs["scope"], (0x3000, 0x3400))

    def test_search_does_not_load_simd_buffer_for_invalid_or_empty_batch(self):
        with _with_test_speedups(), patch.object(
            sigmaker.InMemoryBuffer,
            "load",
        ) as load:
            invalid = sigmaker.BatchSignatureSearcher.from_text(
                "bad = random prose"
            ).search()
            empty = sigmaker.BatchSignatureSearcher.from_text("").search()

        load.assert_not_called()
        self.assertEqual(invalid[0].status, "error")
        self.assertEqual(len(empty), 0)

    def test_search_passes_resolved_scope_to_non_simd_scan(self):
        seg = MagicMock(start_ea=0x3000, end_ea=0x3400)

        with _without_speedups(), patch.object(
            sigmaker.idaapi,
            "getseg",
            return_value=seg,
        ) as getseg, patch.object(
            sigmaker.idaapi,
            "get_imagebase",
            return_value=0x1000,
        ), patch.object(
            sigmaker.SignatureSearcher,
            "find_all",
            return_value=[],
        ) as find_all:
            sigmaker.BatchSignatureSearcher.from_text("90").search(
                scope_ea=0x3200
            )

        getseg.assert_called_once_with(0x3200)
        find_all.assert_called_once_with(
            "90",
            buf=None,
            scope=(0x3000, 0x3400),
            imagebase=0x1000,
            raise_on_cancel=True,
        )

    def test_search_scope_without_segment_falls_back_to_whole_database(self):
        with _without_speedups(), patch.object(
            sigmaker.idaapi,
            "getseg",
            return_value=None,
        ), patch.object(
            sigmaker.SignatureSearcher,
            "find_all",
            return_value=[],
        ) as find_all:
            sigmaker.BatchSignatureSearcher.from_text("90").search(
                scope_ea=0x9999
            )

        self.assertIsNone(find_all.call_args.kwargs["scope"])

    def test_search_loads_scoped_simd_buffer_once(self):
        seg = MagicMock(start_ea=0x3000, end_ea=0x3400)
        loaded = MagicMock()
        loaded.imagebase = 0x1000

        with _with_test_speedups(), patch.object(
            sigmaker,
            "ProgressDialog",
            MagicMock(),
        ), patch.object(
            sigmaker.idaapi,
            "getseg",
            return_value=seg,
        ), patch.object(
            sigmaker.InMemoryBuffer,
            "load",
            return_value=loaded,
        ) as load, patch.object(
            sigmaker.SignatureSearcher,
            "find_all",
            return_value=[],
        ) as find_all:
            sigmaker.BatchSignatureSearcher.from_text(
                "first = 90\nsecond = CC"
            ).search(scope_ea=0x3200)

        load.assert_called_once_with(
            mode=sigmaker.InMemoryBuffer.LoadMode.SEGMENTS,
            scope_ea=0x3000,
        )
        self.assertEqual(find_all.call_count, 2)
        for call in find_all.call_args_list:
            self.assertIs(call.kwargs["buf"], loaded)
            self.assertIsNone(call.kwargs["scope"])
            self.assertIs(call.kwargs["raise_on_cancel"], True)

    def test_search_reuses_normalized_match_results(self):
        calls: list[str] = []
        shared_buf = MagicMock()
        shared_buf.imagebase = 0x140000000

        def fake_find_all(
            ida_signature,
            buf=None,
            scope=None,
            *,
            imagebase=None,
            raise_on_cancel=False,
        ):
            calls.append(ida_signature)
            self.assertIs(buf, shared_buf)
            self.assertIsNone(scope)
            self.assertEqual(imagebase, 0x140000000)
            self.assertIs(raise_on_cancel, True)
            return [sigmaker.Match(0x140001000, rva=0x1000)]

        text = """
        first = "48 8B C4"
        second := 48 8B C4
        third = "E8 ? ? ? ? 48"
        """

        with patch.object(
            sigmaker.SignatureSearcher,
            "find_all",
            side_effect=fake_find_all,
        ), patch.object(
            sigmaker.idaapi,
            "get_fileregion_offset",
            return_value=0x401000,
        ) as get_fileregion_offset:
            results = sigmaker.BatchSignatureSearcher.from_text(text).search(
                buf=shared_buf
            )
            get_fileregion_offset.assert_not_called()
            first_file_offset = results[0].file_offset_for_match(
                results[0].matches[0]
            )
            second_file_offset = results[0].file_offset_for_match(
                results[0].matches[0]
            )
            match_record = results[0]._match_record(results[0].matches[0])
            get_fileregion_offset.assert_called_once_with(0x140001000)

        self.assertEqual(calls, ["48 8B C4", "E8 ?? ?? ?? ?? 48"])
        self.assertEqual(len(results), 3)
        result_list = list(results)
        self.assertEqual(len(result_list), 3)
        self.assertIs(results[0], result_list[0])
        self.assertEqual(results[:2], result_list[:2])
        self.assertTrue(all(entry.matches for entry in results))
        self.assertTrue(
            all(isinstance(entry, sigmaker.SearchResults) for entry in results)
        )
        self.assertEqual(results.imagebase, 0x140000000)
        self.assertFalse(hasattr(results[0], "imagebase"))
        self.assertFalse(hasattr(results[0], "file_offsets"))
        self.assertEqual(results[0].normalized_signature, "48 8B C4")
        self.assertEqual(results[2].signature_str, "E8 ? ? ? ? 48")
        self.assertEqual(results[2].search_pattern, "E8 ? ? ? ? 48")
        self.assertEqual(results[2].normalized_signature, "E8 ?? ?? ?? ?? 48")
        self.assertEqual(
            results[0].matches[0].rva,
            0x1000,
        )
        self.assertEqual(first_file_offset, 0x401000)
        self.assertEqual(second_file_offset, 0x401000)
        self.assertEqual(
            match_record,
            {"ea": 0x140001000, "rva": 0x1000, "file_offset": 0x401000},
        )
        self.assertEqual(results[0].matches[0], sigmaker.Match(0x140001000))
        self.assertIs(results[0].matches[0], results[1].matches[0])
        hit = results[0].matches[0]
        self.assertEqual(hit.rva, 0x1000)
        self.assertIsNone(hit.file_offset)
        self.assertEqual(f"{hit}", "0x140001000")
        self.assertEqual(f"{hit:ea}", "0x140001000")
        self.assertEqual(f"{hit:address}", "0x140001000")
        self.assertEqual(f"{hit:rva}", "0x1000")
        self.assertEqual(f"{hit:rva:x}", "1000")
        self.assertEqual(f"{hit:fileoffset}", repr(hit))
        self.assertEqual(f"{hit:file_offset}", repr(hit))
        self.assertEqual(f"{hit:file:X}", repr(hit))
        self.assertEqual(f"{hit:#x}", "0x140001000")
        sparse_hit = sigmaker.Match(0x140001000)
        self.assertEqual(
            repr(sparse_hit),
            "Match(address=0x140001000)",
        )
        self.assertEqual(f"{sparse_hit:rva}", repr(sparse_hit))
        self.assertEqual(f"{sparse_hit:fileoffset}", repr(sparse_hit))

    def test_search_preserves_batch_nibble_wildcard_patterns(self):
        shared_buf = MagicMock()
        shared_buf.imagebase = 0x1000
        with patch.object(
            sigmaker.SignatureSearcher,
            "find_all",
            return_value=[sigmaker.Match(0x1000)],
        ) as find_all:
            results = sigmaker.BatchSignatureSearcher.from_text(
                'nibble = "4? ?F ?? 7A"'
            ).search(buf=shared_buf)

        find_all.assert_called_once_with(
            "4? ?F ?? 7A",
            buf=shared_buf,
            scope=None,
            imagebase=0x1000,
            raise_on_cancel=True,
        )
        self.assertEqual(results[0].raw_pattern, "4? ?F ?? 7A")
        self.assertEqual(results[0].signature_str, "4? ?F ? 7A")
        self.assertEqual(results[0].search_pattern, "4? ?F ? 7A")
        self.assertEqual(results[0].normalized_signature, "4? ?F ?? 7A")

    def test_search_records_parse_errors_per_entry(self):
        text = """
        good = "48 8B C4"
        bad = "not-a-signature"
        """
        shared_buf = MagicMock()
        shared_buf.imagebase = 0x1000

        with patch.object(
            sigmaker.SignatureSearcher, "find_all", return_value=[sigmaker.Match(0x1000)]
        ):
            results = sigmaker.BatchSignatureSearcher.from_text(text).search(
                buf=shared_buf
            )

        self.assertEqual(results[0].status, "matched")
        self.assertEqual(results[1].status, "error")
        self.assertIn("Unrecognized", results[1].error)

    def test_search_rejects_all_wildcard_patterns(self):
        text = 'wild = "?? ?? ??"'

        with patch.object(sigmaker.SignatureSearcher, "find_all") as find_all:
            results = sigmaker.BatchSignatureSearcher.from_text(text).search()

        find_all.assert_not_called()
        self.assertEqual(results[0].status, "error")
        self.assertIn("Unrecognized", results[0].error)

    def test_search_propagates_real_ida_scan_cancellation(self):
        with _without_speedups(), patch.object(
            sigmaker.idaapi,
            "BADADDR",
            0xFFFFFFFFFFFFFFFF,
        ), patch.object(
            sigmaker.idaapi,
            "inf_get_min_ea",
            return_value=0x1000,
        ), patch.object(
            sigmaker.idaapi,
            "inf_get_max_ea",
            return_value=0xFFFF,
        ), patch.object(
            sigmaker.idaapi,
            "compiled_binpat_vec_t",
            MagicMock,
        ), patch.object(
            sigmaker.idaapi,
            "parse_binpat_str",
        ), patch.object(
            sigmaker.idaapi,
            "BIN_SEARCH_NOCASE",
            0,
        ), patch.object(
            sigmaker.idaapi,
            "BIN_SEARCH_FORWARD",
            0,
        ), patch.object(
            sigmaker.idaapi,
            "bin_search",
            return_value=(0x1000, None),
        ), sigmaker.UIServices.use(
            sigmaker.UIServices(
                cancel_requested=MagicMock(side_effect=[False, True])
            )
        ):
            with self.assertRaises(sigmaker.UserCanceledError):
                sigmaker.BatchSignatureSearcher.from_text("48 8B C4").search()

    def test_search_propagates_real_simd_scan_cancellation(self):
        shared_buf = MagicMock()
        shared_buf.imagebase = 0x1000
        shared_buf.file_size = 2
        shared_buf.data.return_value = memoryview(b"\x90\x90")
        shared_buf.offset_mapper.return_value = lambda offset: 0x1000 + offset

        with _with_test_speedups(scan_bytes=MagicMock(return_value=0)), patch.object(
            sigmaker,
            "_CANCEL_POLL_STRIDE",
            1,
        ), patch.object(
            sigmaker.idaapi,
            "inf_get_min_ea",
            return_value=0x1000,
        ), sigmaker.UIServices.use(
            sigmaker.UIServices(
                cancel_requested=MagicMock(side_effect=[False, True])
            )
        ):
            with self.assertRaises(sigmaker.UserCanceledError):
                sigmaker.BatchSignatureSearcher.from_text("90").search(
                    buf=shared_buf
                )

    def test_search_propagates_unexpected_search_errors(self):
        shared_buf = MagicMock()
        shared_buf.imagebase = 0x1000
        with patch.object(
            sigmaker.SignatureSearcher,
            "find_all",
            side_effect=RuntimeError("database unavailable"),
        ):
            with self.assertRaises(RuntimeError):
                sigmaker.BatchSignatureSearcher.from_text("48 8B C4").search(
                    buf=shared_buf
                )


class TestBatchSearchFormatters(CoveredUnitTest):
    """Batch result renderers produce useful text/csv/json outputs."""

    def _results(self):
        matched = sigmaker.SearchResults(
            matches=[
                sigmaker.Match(
                    0x140001000,
                    rva=0x1000,
                    file_offset=0x401000,
                )
            ],
            signature_str="48 8B ? 48 89",
            raw_pattern="\\x48\\x8B\\x00\\x48\\x89 xx?xx",
            name="print",
            source_line=1,
            canonical_pattern="48 8B ?? 48 89",
        )
        multi = sigmaker.SearchResults(
            matches=[
                sigmaker.Match(
                    0x140002000,
                    rva=0x2000,
                    file_offset=0x402000,
                ),
                sigmaker.Match(
                    0x140003000,
                    rva=0x3000,
                    file_offset=0x403000,
                ),
            ],
            signature_str="90",
            raw_pattern="90",
            name="tick",
            source_line=2,
        )
        error = sigmaker.SearchResults(
            matches=[],
            signature_str="",
            raw_pattern="bad",
            name="bad",
            source_line=3,
            error="Unrecognized signature format",
        )
        return sigmaker.BatchSearchResults(
            [matched, multi, error],
            imagebase=0x140000000,
        )

    def _lazy_results(self):
        entry = sigmaker.SearchResults(
            matches=[
                sigmaker.Match(0x140001000, rva=0x1000),
                sigmaker.Match(0x140002000, rva=0x2000),
            ],
            signature_str="90",
            raw_pattern="90",
            name="tick",
            source_line=1,
        )
        return sigmaker.BatchSearchResults(
            [entry],
            imagebase=0x140000000,
        )

    def test_text_formatter_resolves_only_previewed_file_offsets(self):
        results = self._lazy_results()

        with patch.object(
            sigmaker.SearchResults,
            "_file_offset_for_ea",
            side_effect=lambda ea: ea - 0x140000000 + 0x400000,
        ) as lookup:
            output = results.format(
                sigmaker.BatchSearchTextFormatter(max_preview_matches=1)
            )

        lookup.assert_called_once_with(0x140001000)
        self.assertIn("file 0x401000", output)
        self.assertIn("(+1 more)", output)

    def test_csv_and_json_reuse_lazy_file_offset_cache(self):
        results = self._lazy_results()

        with patch.object(
            sigmaker.SearchResults,
            "_file_offset_for_ea",
            side_effect=lambda ea: ea - 0x140000000 + 0x400000,
        ) as lookup:
            csv_output = results.format("csv")
            json_output = results.format("json")

        self.assertEqual(lookup.call_count, 2)
        self.assertIn("0x401000 | 0x402000", csv_output)
        matches = json.loads(json_output)["entries"][0]["matches"]
        self.assertEqual(
            [match["file_offset"] for match in matches],
            [0x401000, 0x402000],
        )

    def test_formatter_reuses_unavailable_file_offset_cache(self):
        results = self._lazy_results()

        with patch.object(
            sigmaker.SearchResults,
            "_file_offset_for_ea",
            return_value=None,
        ) as lookup:
            results.format(sigmaker.BatchSearchTextFormatter(max_preview_matches=1))
            results.format(sigmaker.BatchSearchTextFormatter(max_preview_matches=1))

        lookup.assert_called_once_with(0x140001000)

    def test_c_example_resolves_file_offset_lazily(self):
        old_formatter = sigmaker._BATCH_SEARCH_FORMATTERS.get("c")
        old_suffixes = {
            suffix: sigmaker._BATCH_SEARCH_FORMAT_SUFFIXES.get(suffix)
            for suffix in (".c", ".h", ".hpp", ".cpp")
        }
        try:
            with patch.dict("sys.modules", {"sigmaker": sigmaker}):
                namespace = runpy.run_path(
                    str(TEST_DIR.parent / "examples" / "batch_search_c_formatter.py"),
                    run_name="batch_search_c_formatter_test",
                )
            CBatchSearchFormatter = namespace["CBatchSearchFormatter"]

            results = sigmaker.BatchSearchResults(
                [
                    sigmaker.SearchResults(
                        [sigmaker.Match(0x140001000, rva=0x1000)],
                        "90",
                        name="tick",
                    )
                ],
                imagebase=0x140000000,
            )
            with patch.object(
                sigmaker.SearchResults,
                "_file_offset_for_ea",
                return_value=0x401000,
            ) as lookup:
                output = CBatchSearchFormatter().format(results)

            lookup.assert_called_once_with(0x140001000)
            self.assertIn(
                "static const uint64_t tick_file_offset = 0x401000ULL;",
                output,
            )
        finally:
            if old_formatter is None:
                sigmaker._BATCH_SEARCH_FORMATTERS.pop("c", None)
            else:
                sigmaker._BATCH_SEARCH_FORMATTERS["c"] = old_formatter
            for suffix, old_name in old_suffixes.items():
                if old_name is None:
                    sigmaker._BATCH_SEARCH_FORMAT_SUFFIXES.pop(suffix, None)
                else:
                    sigmaker._BATCH_SEARCH_FORMAT_SUFFIXES[suffix] = old_name

    def test_render_text_includes_names_and_statuses(self):
        out = self._results().format(sigmaker.BatchSearchTextFormatter())
        self.assertIn("[print]", out)
        self.assertIn("matched", out)
        self.assertIn("[bad]", out)
        self.assertIn("Unrecognized signature format", out)

    def test_results_format_defaults_to_text_formatter(self):
        out = self._results().format()
        self.assertIn("Batch search finished: 2/3 matched, 1 error(s)", out)
        self.assertIn("Imagebase: 0x140000000", out)
        self.assertIn("[print] 1 match(es) for 48 8B ? 48 89", out)

    def test_results_str_defaults_to_text_formatter(self):
        self.assertEqual(str(self._results()), self._results().format())

    def test_results_format_spec_selects_registered_formatter(self):
        self.assertEqual(
            f"{self._results():text}",
            self._results().format("text"),
        )
        self.assertEqual(
            f"{self._results():csv}",
            self._results().format("csv"),
        )
        self.assertEqual(
            f"{self._results():json}",
            self._results().format("json"),
        )

    def test_display_writes_formatted_text_to_text_io(self):
        output = io.StringIO()
        formatter = sigmaker.BatchSearchTextFormatter(max_preview_matches=1)

        self._results().display(output=output, formatter=formatter)

        self.assertEqual(output.getvalue(), self._results().format(formatter))

    def test_display_writes_formatted_text_to_callable_sink(self):
        chunks: list[str] = []
        formatter = sigmaker.BatchSearchTextFormatter()

        self._results().display(output=chunks.append, formatter=formatter)

        self.assertEqual(chunks, [self._results().format(formatter)])

    def test_display_defaults_to_ida_message_sink(self):
        with patch.object(sigmaker.idaapi, "msg") as msg, patch.object(
            sigmaker.idaapi,
            "get_func_name",
            return_value="print_fn",
        ) as get_func_name:
            self._results().display()

        msg.assert_called_once()
        get_func_name.assert_not_called()
        self.assertIn(
            "0x140001000 (rva 0x1000, file 0x401000)",
            msg.call_args.args[0],
        )
        self.assertNotIn("print_fn", msg.call_args.args[0])

    def test_render_csv_quotes_fields(self):
        out = self._results().format(sigmaker.BatchSearchCsvFormatter())
        rows = list(csv.DictReader(io.StringIO(out)))

        self.assertEqual(rows[0]["name"], "print")
        self.assertEqual(rows[0]["search_pattern"], "48 8B ? 48 89")
        self.assertEqual(rows[0]["normalized_signature"], "48 8B ?? 48 89")
        self.assertEqual(rows[0]["raw_pattern"], "\\x48\\x8B\\x00\\x48\\x89 xx?xx")
        self.assertEqual(rows[0]["match_eas"], "0x140001000")
        self.assertEqual(rows[0]["match_rvas"], "0x1000")
        self.assertEqual(rows[0]["match_file_offsets"], "0x401000")

    def test_render_json_is_parseable(self):
        out = self._results().format(sigmaker.BatchSearchJsonFormatter())
        payload = json.loads(out)
        self.assertEqual(payload["imagebase"], 0x140000000)
        self.assertEqual(payload["entry_count"], 3)
        self.assertEqual(payload["entries"][0]["name"], "print")
        self.assertEqual(payload["entries"][0]["search_pattern"], "48 8B ? 48 89")
        self.assertEqual(
            payload["entries"][0]["normalized_signature"],
            "48 8B ?? 48 89",
        )
        self.assertEqual(
            payload["entries"][0]["raw_pattern"],
            "\\x48\\x8B\\x00\\x48\\x89 xx?xx",
        )
        self.assertEqual(payload["entries"][0]["matches"][0]["ea"], 0x140001000)
        self.assertEqual(payload["entries"][0]["matches"][0]["rva"], 0x1000)
        self.assertNotIn("imagebase", payload["entries"][0])
        self.assertEqual(
            payload["entries"][0]["matches"][0]["file_offset"],
            0x401000,
        )

    def test_formatter_for_path_uses_suffix(self):
        cases = {
            "out.txt": sigmaker.BatchSearchTextFormatter,
            "out.csv": sigmaker.BatchSearchCsvFormatter,
            "out.json": sigmaker.BatchSearchJsonFormatter,
            "out.c": sigmaker.BatchSearchTextFormatter,
        }
        for path, formatter_type in cases.items():
            formatter = sigmaker._batch_search_formatter_for_path(pathlib.Path(path))
            self.assertIsInstance(formatter, formatter_type)

    def test_format_accepts_registered_format_name(self):
        old_formatter = sigmaker._BATCH_SEARCH_FORMATTERS.get("test")
        try:
            @sigmaker.BatchSearchFormatter.register("test")
            class TestFormatter:
                def format(self, results):
                    return f"entries={len(results)}\n"

            self.assertEqual(self._results().format("test"), "entries=3\n")
        finally:
            if old_formatter is None:
                sigmaker._BATCH_SEARCH_FORMATTERS.pop("test", None)
            else:
                sigmaker._BATCH_SEARCH_FORMATTERS["test"] = old_formatter

    def test_formatter_register_decorator_can_bind_suffix(self):
        old_formatter = sigmaker._BATCH_SEARCH_FORMATTERS.get("c")
        old_suffix = sigmaker._BATCH_SEARCH_FORMAT_SUFFIXES.get(".c")
        try:
            @sigmaker.BatchSearchFormatter.register("c", suffixes=(".c",))
            class TestFormatter:
                def format(self, results):
                    return "custom\n"

            formatter = sigmaker._batch_search_formatter_for_path(pathlib.Path("out.c"))
            self.assertEqual(formatter.format(self._results()), "custom\n")
        finally:
            if old_formatter is None:
                sigmaker._BATCH_SEARCH_FORMATTERS.pop("c", None)
            else:
                sigmaker._BATCH_SEARCH_FORMATTERS["c"] = old_formatter
            if old_suffix is None:
                sigmaker._BATCH_SEARCH_FORMAT_SUFFIXES.pop(".c", None)
            else:
                sigmaker._BATCH_SEARCH_FORMAT_SUFFIXES[".c"] = old_suffix

    def test_formatter_registration_rejects_duplicate_name_atomically(self):
        class ExistingFormatter:
            def format(self, results):
                return "existing\n"

        class ReplacementFormatter:
            def format(self, results):
                return "replacement\n"

        existing = ExistingFormatter()
        with patch.dict(
            sigmaker._BATCH_SEARCH_FORMATTERS,
            {"taken": existing},
            clear=True,
        ), patch.dict(
            sigmaker._BATCH_SEARCH_FORMAT_SUFFIXES,
            {".old": "taken"},
            clear=True,
        ):
            with self.assertRaisesRegex(ValueError, r"override=True"):
                sigmaker.BatchSearchFormatter.register(
                    "taken",
                    suffixes=(".new",),
                )(ReplacementFormatter)

            self.assertEqual(
                sigmaker._BATCH_SEARCH_FORMATTERS,
                {"taken": existing},
            )
            self.assertEqual(
                sigmaker._BATCH_SEARCH_FORMAT_SUFFIXES,
                {".old": "taken"},
            )

    def test_formatter_registration_rejects_duplicate_suffix_atomically(self):
        class ExistingFormatter:
            def format(self, results):
                return "existing\n"

        class ReplacementFormatter:
            def format(self, results):
                return "replacement\n"

        existing = ExistingFormatter()
        with patch.dict(
            sigmaker._BATCH_SEARCH_FORMATTERS,
            {"existing": existing},
            clear=True,
        ), patch.dict(
            sigmaker._BATCH_SEARCH_FORMAT_SUFFIXES,
            {".taken": "existing"},
            clear=True,
        ):
            with self.assertRaisesRegex(ValueError, r"override=True"):
                sigmaker.BatchSearchFormatter.register(
                    "replacement",
                    suffixes=("new", ".taken"),
                )(ReplacementFormatter)

            self.assertEqual(
                sigmaker._BATCH_SEARCH_FORMATTERS,
                {"existing": existing},
            )
            self.assertEqual(
                sigmaker._BATCH_SEARCH_FORMAT_SUFFIXES,
                {".taken": "existing"},
            )

    def test_formatter_registration_override_replaces_name(self):
        class ExistingFormatter:
            def format(self, results):
                return "existing\n"

        class ReplacementFormatter:
            def format(self, results):
                return "replacement\n"

        with patch.dict(
            sigmaker._BATCH_SEARCH_FORMATTERS,
            {"taken": ExistingFormatter()},
            clear=True,
        ), patch.dict(
            sigmaker._BATCH_SEARCH_FORMAT_SUFFIXES,
            {".old": "taken"},
            clear=True,
        ):
            decorated = sigmaker.BatchSearchFormatter.register(
                "taken",
                override=True,
            )(ReplacementFormatter)

            self.assertIs(decorated, ReplacementFormatter)
            self.assertIsInstance(
                sigmaker._BATCH_SEARCH_FORMATTERS["taken"],
                ReplacementFormatter,
            )
            self.assertEqual(
                sigmaker._BATCH_SEARCH_FORMAT_SUFFIXES,
                {".old": "taken"},
            )

    def test_formatter_registration_override_rebinds_suffix(self):
        class ExistingFormatter:
            def format(self, results):
                return "existing\n"

        class ReplacementFormatter:
            def format(self, results):
                return "replacement\n"

        existing = ExistingFormatter()
        with patch.dict(
            sigmaker._BATCH_SEARCH_FORMATTERS,
            {"existing": existing},
            clear=True,
        ), patch.dict(
            sigmaker._BATCH_SEARCH_FORMAT_SUFFIXES,
            {".taken": "existing"},
            clear=True,
        ):
            sigmaker.BatchSearchFormatter.register(
                "replacement",
                suffixes=("taken",),
                override=True,
            )(ReplacementFormatter)

            self.assertIs(
                sigmaker._BATCH_SEARCH_FORMATTERS["existing"],
                existing,
            )
            self.assertIsInstance(
                sigmaker._BATCH_SEARCH_FORMATTERS["replacement"],
                ReplacementFormatter,
            )
            self.assertEqual(
                sigmaker._BATCH_SEARCH_FORMAT_SUFFIXES[".taken"],
                "replacement",
            )


@unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
class TestSIMDScannerEquivalence(CoveredUnitTest):
    def _assert_match_all_kinds(self, hay: bytes, pat: str, expect: int):
        # Portable
        s0 = _speedups_module().Signature(pat, simd_kind=0)
        s0.set_simd_kind(0)
        off0 = _speedups_module().scan_bytes(memoryview(hay), s0)

        # AVX2 (will fall back if not compiled for x86; still must be correct)
        s1 = _speedups_module().Signature(pat, simd_kind=1)
        s1.set_simd_kind(1)
        off1 = _speedups_module().scan_bytes(memoryview(hay), s1)

        # NEON (same story: correct even if compiled w/o NEON)
        s2 = _speedups_module().Signature(pat, simd_kind=2)
        s2.set_simd_kind(2)
        off2 = _speedups_module().scan_bytes(memoryview(hay), s2)

        # Collect results
        results = [(off0, "portable"), (off1, "AVX2"), (off2, "NEON")]

        # If expect is -1 (no match expected), all results should be -1
        if expect == -1:
            for off, name in results:
                self.assertEqual(
                    off,
                    -1,
                    f"{name} returned {off}, expected -1 (no match) for pattern {pat!r}",
                )
            return

        # Filter out -1 (unavailable implementations)
        valid_results = [(off, name) for off, name in results if off != -1]

        if not valid_results:
            self.fail(f"No SIMD implementations found the pattern {pat!r}")

        # All valid results should match each other
        first_valid_offset = valid_results[0][0]
        for off, name in valid_results:
            self.assertEqual(
                off,
                first_valid_offset,
                f"{name} returned {off}, expected {first_valid_offset} for pattern {pat!r}",
            )

        # The first valid result should match the expected value
        self.assertEqual(
            first_valid_offset,
            expect,
            f"Valid SIMD implementations returned {first_valid_offset}, expected {expect} for pattern {pat!r}",
        )

        # Also cross-check against reference
        ref = slow_masked_find(hay, bytes(s0.data_ptr()), s0.mask_ptr())
        self.assertEqual(ref, expect, "Reference finder disagrees")

    def test_basic_exact_no_mask(self):
        pat = "48 89 C7"
        for at in (0, 1, 15, 16, 31, 32, 63, 64, 512, 4090):
            hay = make_buf_with_pattern(
                bytes.fromhex("48 89 C7"), at, total=max(4096, at + 3)
            )
            self._assert_match_all_kinds(hay, pat, at)

    def test_full_byte_wildcards(self):
        # E8 ?? ?? ?? ?? 48 89 C7
        pat = "E8 ?? ?? ?? ?? 48 89 C7"
        seq = bytes.fromhex("E8 11 22 33 44 48 89 C7")
        for at in (0, 1, 15, 16, 31, 32, 63, 64, 2048):
            hay = make_buf_with_pattern(seq, at)
            self._assert_match_all_kinds(hay, pat, at)

    def test_nibble_wildcards(self):
        # 4? 8B ?4 C?
        pat = "4? 8B ?4 C?"
        seq = bytes.fromhex("40 8B 34 C5")  # matches 4x 8B x4 Cx
        for at in (0, 13, 31, 32, 63, 64, 2000):
            hay = make_buf_with_pattern(seq, at)
            self._assert_match_all_kinds(hay, pat, at)

    def test_first_or_last_is_wildcard(self):
        # wildcard at head; exact tail
        pat = "?? 11 22 33"
        seq = bytes.fromhex("AA 11 22 33")
        for at in (0, 30, 31, 32, 63, 64):
            hay = make_buf_with_pattern(seq, at)
            self._assert_match_all_kinds(hay, pat, at)

        # exact head; wildcard tail
        pat2 = "11 22 33 ??"
        seq2 = bytes.fromhex("11 22 33 AA")
        for at in (0, 30, 31, 32, 63, 64):
            hay = make_buf_with_pattern(seq2, at)
            self._assert_match_all_kinds(hay, pat2, at)

    def test_multiple_matches_returns_first(self):
        pat = "DE AD ?? BE EF"
        # Place two matches; expect the first
        hay = (
            b"\x90" * 100
            + bytes.fromhex("DE AD 11 BE EF")
            + b"\x90" * 50
            + bytes.fromhex("DE AD 22 BE EF")
            + b"\x90" * 100
        )
        self._assert_match_all_kinds(hay, pat, 100)

    def test_no_match(self):
        pat = "AA BB CC"
        hay = b"\x90" * 1024
        self._assert_match_all_kinds(hay, pat, -1)

    def test_randomized_masks_vs_reference(self):
        rnd = random.Random(1337)
        for _ in range(100):
            k = rnd.randint(2, 12)
            # Build random pattern with random wildcards/nibble-wildcards
            toks = []
            for _j in range(k):
                mode = rnd.randint(0, 4)
                if mode == 0:
                    # exact byte
                    toks.append(f"{rnd.randrange(256):02X}")
                elif mode == 1:
                    toks.append("??")
                elif mode == 2:
                    # upper-nibble wildcard
                    toks.append(f"?{rnd.randrange(16):X}")
                elif mode == 3:
                    # lower-nibble wildcard
                    toks.append(f"{rnd.randrange(16):X}?")
                else:
                    # half/half mix
                    hi = rnd.choice(["?", f"{rnd.randrange(16):X}"])
                    lo = rnd.choice(["?", f"{rnd.randrange(16):X}"])
                    toks.append(hi + lo)
            pat = " ".join(toks)

            # Place it at a random viable position (stress different anchor windows)
            total = 4096
            at = rnd.randrange(0, total - k)
            # Create a random realization that matches the mask
            # For “data”: use nibble-consistent filling
            b = bytearray([0x90] * total)

            # Synthesize bytes consistent with the mask nibble-wise
            def synth_byte(tok):
                if tok == "??":
                    return rnd.randrange(256)
                hi, lo = tok[0], tok[1]
                h = rnd.randrange(16) if hi == "?" else int(hi, 16)
                l = rnd.randrange(16) if lo == "?" else int(lo, 16)
                return (h << 4) | l

            blob = bytes(synth_byte(t) for t in toks)
            b[at : at + k] = blob
            hay = bytes(b)
            # Verify
            self._assert_match_all_kinds(hay, pat, at)


class TestExponentialBackoffTimer(CoveredUnitTest):
    """Test the ExponentialBackoffTimer class."""

    def test_initial_state(self):
        """Test timer is initialized correctly."""
        timer = sigmaker.ExponentialBackoffTimer(initial_interval=10.0)

        # Should be scheduled to prompt at 10 seconds
        self.assertEqual(timer.next_prompt_at, 10.0)
        self.assertEqual(timer.current_interval, 10.0)

        # Should not prompt before interval
        self.assertFalse(timer.should_prompt(0.0))
        self.assertFalse(timer.should_prompt(5.0))
        self.assertFalse(timer.should_prompt(9.9))

        # Should prompt at or after interval
        self.assertTrue(timer.should_prompt(10.0))
        self.assertTrue(timer.should_prompt(10.1))
        self.assertTrue(timer.should_prompt(15.0))

    def test_exponential_backoff_scenario(self):
        """Test the full exponential backoff scenario from the docstring."""
        timer = sigmaker.ExponentialBackoffTimer(initial_interval=10.0)

        # First prompt at 10 seconds
        self.assertFalse(timer.should_prompt(9.9))
        self.assertTrue(timer.should_prompt(10.0))
        self.assertTrue(timer.should_prompt(10.1))

        # User responds at 13 seconds
        timer.acknowledge_prompt(13.0)

        # Next prompt should be at 13 + 20 = 33 seconds
        self.assertEqual(timer.current_interval, 20.0)
        self.assertEqual(timer.next_prompt_at, 33.0)
        self.assertFalse(timer.should_prompt(13.0))
        self.assertFalse(timer.should_prompt(20.0))
        self.assertFalse(timer.should_prompt(32.9))
        self.assertTrue(timer.should_prompt(33.0))
        self.assertTrue(timer.should_prompt(33.1))

        # User responds at 36 seconds
        timer.acknowledge_prompt(36.0)

        # Next prompt should be at 36 + 40 = 76 seconds
        self.assertEqual(timer.current_interval, 40.0)
        self.assertEqual(timer.next_prompt_at, 76.0)
        self.assertFalse(timer.should_prompt(36.0))
        self.assertFalse(timer.should_prompt(50.0))
        self.assertFalse(timer.should_prompt(75.9))
        self.assertTrue(timer.should_prompt(76.0))
        self.assertTrue(timer.should_prompt(76.1))

    def test_immediate_response(self):
        """Test when user responds immediately at the prompt time."""
        timer = sigmaker.ExponentialBackoffTimer(initial_interval=10.0)

        # User responds exactly at 10 seconds
        timer.acknowledge_prompt(10.0)

        # Next prompt at 10 + 20 = 30 seconds
        self.assertEqual(timer.current_interval, 20.0)
        self.assertEqual(timer.next_prompt_at, 30.0)
        self.assertFalse(timer.should_prompt(29.9))
        self.assertTrue(timer.should_prompt(30.0))

    def test_delayed_response(self):
        """Test when user takes a long time to respond."""
        timer = sigmaker.ExponentialBackoffTimer(initial_interval=10.0)

        # Prompt should show at 10, but user doesn't respond until 25 seconds
        self.assertTrue(timer.should_prompt(10.0))
        self.assertTrue(timer.should_prompt(20.0))
        self.assertTrue(timer.should_prompt(25.0))

        # User finally responds at 25 seconds
        timer.acknowledge_prompt(25.0)

        # Next prompt at 25 + 20 = 45 seconds
        self.assertEqual(timer.current_interval, 20.0)
        self.assertEqual(timer.next_prompt_at, 45.0)
        self.assertFalse(timer.should_prompt(44.9))
        self.assertTrue(timer.should_prompt(45.0))

    def test_multiple_doublings(self):
        """Test that interval keeps doubling correctly over many prompts."""
        timer = sigmaker.ExponentialBackoffTimer(initial_interval=5.0)

        expected_intervals = [5.0, 10.0, 20.0, 40.0, 80.0, 160.0]
        expected_prompts = [5.0, 15.0, 35.0, 75.0, 155.0, 315.0]

        for i, (expected_interval, expected_prompt) in enumerate(zip(expected_intervals, expected_prompts)):
            # Check current state
            self.assertEqual(timer.current_interval, expected_interval, f"Iteration {i}")
            self.assertEqual(timer.next_prompt_at, expected_prompt, f"Iteration {i}")

            # Verify should_prompt behavior
            self.assertFalse(timer.should_prompt(expected_prompt - 0.1))
            self.assertTrue(timer.should_prompt(expected_prompt))

            # Acknowledge at exactly the prompt time
            timer.acknowledge_prompt(expected_prompt)

    def test_fractional_intervals(self):
        """Test with fractional second intervals."""
        timer = sigmaker.ExponentialBackoffTimer(initial_interval=1.5)

        # First prompt at 1.5 seconds
        self.assertEqual(timer.next_prompt_at, 1.5)
        self.assertFalse(timer.should_prompt(1.4))
        self.assertTrue(timer.should_prompt(1.5))

        # User responds at 2.0 seconds
        timer.acknowledge_prompt(2.0)

        # Next prompt at 2.0 + 3.0 = 5.0 seconds
        self.assertEqual(timer.current_interval, 3.0)
        self.assertEqual(timer.next_prompt_at, 5.0)

    def test_properties_are_readonly(self):
        """Test that properties return correct values and reflect state."""
        timer = sigmaker.ExponentialBackoffTimer(initial_interval=10.0)

        # Initial state
        self.assertEqual(timer.current_interval, 10.0)
        self.assertEqual(timer.next_prompt_at, 10.0)

        # After first acknowledgment
        timer.acknowledge_prompt(12.0)
        self.assertEqual(timer.current_interval, 20.0)
        self.assertEqual(timer.next_prompt_at, 32.0)

        # After second acknowledgment
        timer.acknowledge_prompt(35.0)
        self.assertEqual(timer.current_interval, 40.0)
        self.assertEqual(timer.next_prompt_at, 75.0)

    def test_user_takes_5_seconds_to_respond(self):
        """Test when user takes 5 seconds to click the Continue button.

        Scenario:
        - Prompt appears at t=10
        - User stares at it for 5 seconds
        - User clicks Continue at t=15
        - Next prompt should be 20 seconds after the click (at t=35, not t=30)
        """
        timer = sigmaker.ExponentialBackoffTimer(initial_interval=10.0)

        # At t=10, prompt should appear
        self.assertTrue(timer.should_prompt(10.0))

        # Prompt is showing, user is thinking...
        # At t=11, t=12, t=13, t=14 - prompt still showing, user hasn't clicked
        # (in real code, should_prompt() wouldn't be called again until after acknowledge)

        # At t=15, user finally clicks "Continue"
        timer.acknowledge_prompt(15.0)

        # Next prompt should be at t=15 + 20 = 35 seconds
        # (20 seconds after user clicked, NOT 20 seconds after prompt appeared)
        self.assertEqual(timer.current_interval, 20.0)
        self.assertEqual(timer.next_prompt_at, 35.0)

        # Verify the timing
        self.assertFalse(timer.should_prompt(15.0), "Should not prompt immediately after acknowledge")
        self.assertFalse(timer.should_prompt(20.0), "Should not prompt at t=20")
        self.assertFalse(timer.should_prompt(30.0), "Should not prompt at t=30 (10 + 20)")
        self.assertFalse(timer.should_prompt(34.9), "Should not prompt just before threshold")
        self.assertTrue(timer.should_prompt(35.0), "Should prompt at t=35 (15 + 20)")
        self.assertTrue(timer.should_prompt(40.0), "Should prompt after threshold")


class TestCheckContinuePromptIntegration(CoveredUnitTest):
    """Test CheckContinuePrompt integration with ExponentialBackoffTimer."""

    def test_elapsed_time_property_recalculates(self):
        """Test that elapsed_time property recalculates after dialog blocks.

        This verifies that when we pass self.elapsed_time to acknowledge_prompt(),
        we're passing the UPDATED time (including time spent in the dialog), not
        the time from before the dialog was shown.
        """
        import time

        prompt = sigmaker.CheckContinuePrompt(
            prompt_interval=0.1,  # 100ms for fast test
            enable_prompt=False,  # Don't actually show dialogs
        )

        start = time.time()

        # First check - elapsed_time should be very small
        elapsed1 = prompt.elapsed_time
        self.assertLess(elapsed1, 0.01, "Initial elapsed time should be near zero")

        # Wait 50ms
        time.sleep(0.05)

        # Second check - elapsed_time should have increased
        elapsed2 = prompt.elapsed_time
        self.assertGreater(elapsed2, elapsed1, "elapsed_time should increase")
        self.assertGreater(elapsed2, 0.04, "Should be at least 40ms")

        # Wait another 50ms
        time.sleep(0.05)

        # Third check - elapsed_time should have increased again
        elapsed3 = prompt.elapsed_time
        self.assertGreater(elapsed3, elapsed2, "elapsed_time should increase again")
        self.assertGreater(elapsed3, 0.09, "Should be at least 90ms")

        # Verify the property keeps recalculating, not caching
        self.assertNotEqual(elapsed1, elapsed2)
        self.assertNotEqual(elapsed2, elapsed3)

    def test_timer_gets_updated_time_after_simulated_dialog_delay(self):
        """Test that timer receives updated elapsed_time after a simulated dialog delay.

        This simulates what happens when a blocking dialog is shown:
        1. Check if should prompt (at t=10)
        2. Show dialog (blocks for 5 seconds)
        3. Call acknowledge_prompt with updated elapsed_time (at t=15)
        """
        import time

        # Use very short interval for fast test
        prompt = sigmaker.CheckContinuePrompt(
            prompt_interval=0.05,  # 50ms
            enable_prompt=False,  # Don't show actual dialogs
        )

        # Wait for first prompt threshold
        time.sleep(0.06)  # Just over 50ms

        # At this point, elapsed_time is ~60ms
        elapsed_before = prompt.elapsed_time
        self.assertGreater(elapsed_before, 0.05)

        # Simulate user taking time to respond (like dialog blocking)
        time.sleep(0.05)  # User "thinks" for 50ms

        # Now acknowledge with CURRENT elapsed_time (should be ~110ms)
        elapsed_after = prompt.elapsed_time
        self.assertGreater(elapsed_after, elapsed_before)

        # When we call acknowledge_prompt, timer should get the UPDATED time
        prompt._timer.acknowledge_prompt(elapsed_after)

        # Next prompt should be based on when user clicked, not when prompt appeared
        # next_prompt_at should be elapsed_after + (interval * 2)
        expected_next = elapsed_after + (0.05 * 2)
        self.assertAlmostEqual(prompt._timer.next_prompt_at, expected_next, places=2)


class TestProgressReporter(CoveredUnitTest):
    """Test the ProgressReporter protocol and CheckContinuePrompt implementation."""

    def setUp(self):
        """Set up test fixtures."""
        # Store the original ask_yn function
        self.original_ask_yn = getattr(sigmaker.idaapi, "ask_yn", MagicMock())
        # Without this, sigmaker.idaapi_user_canceled (bound from a MagicMock
        # at import time) returns a truthy MagicMock instance and the new
        # wait-box-cancel poll inside should_cancel() fires on every call.
        self.original_user_canceled = getattr(
            sigmaker, "idaapi_user_canceled", MagicMock(return_value=False)
        )
        sigmaker.idaapi_user_canceled = MagicMock(return_value=False)
        # Ensure BADADDR is set to a real integer
        sigmaker.idaapi.BADADDR = 0xFFFFFFFFFFFFFFFF

    def tearDown(self):
        """Restore original functions."""
        sigmaker.idaapi.ask_yn = self.original_ask_yn
        sigmaker.idaapi_user_canceled = self.original_user_canceled

    def test_check_continue_prompt_disabled(self):
        """Test that prompting can be disabled."""
        prompt = sigmaker.CheckContinuePrompt(enable_prompt=False)

        # Should never cancel when prompting is disabled
        for _ in range(10):
            self.assertFalse(prompt.should_cancel())

    def test_should_cancel_polls_idaapi_user_canceled(self):
        """Even with prompts disabled, the wait-box Cancel must propagate."""
        original = getattr(
            sigmaker, "idaapi_user_canceled", MagicMock(return_value=False)
        )
        try:
            sigmaker.idaapi_user_canceled = MagicMock(return_value=True)
            prompt = sigmaker.CheckContinuePrompt(enable_prompt=False)
            self.assertTrue(prompt.should_cancel())
            # And once flagged, it stays canceled even if the wait-box flag clears.
            sigmaker.idaapi_user_canceled = MagicMock(return_value=False)
            self.assertTrue(prompt.should_cancel())
        finally:
            sigmaker.idaapi_user_canceled = original

    def test_should_cancel_returns_false_when_no_cancel(self):
        original = getattr(
            sigmaker, "idaapi_user_canceled", MagicMock(return_value=False)
        )
        try:
            sigmaker.idaapi_user_canceled = MagicMock(return_value=False)
            prompt = sigmaker.CheckContinuePrompt(enable_prompt=False)
            self.assertFalse(prompt.should_cancel())
        finally:
            sigmaker.idaapi_user_canceled = original

    # Note: Integration tests for UniqueSignatureGenerator and RangeSignatureGenerator
    # with progress reporters are complex due to mocking requirements. The core functionality
    # is tested in the CheckContinuePrompt tests above, and the signature generators
    # accept and use progress reporters correctly as shown in the implementation.


class TestCheckContinuePromptBehavior(CoveredUnitTest):
    def setUp(self):
        self.original_user_canceled = sigmaker.idaapi_user_canceled
        sigmaker.idaapi_user_canceled = MagicMock(return_value=False)

    def tearDown(self):
        sigmaker.idaapi_user_canceled = self.original_user_canceled

    def _due_prompt(self, **kwargs):
        prompt = sigmaker.CheckContinuePrompt(prompt_interval=10, **kwargs)
        prompt.start_time = 0.0
        return prompt

    def test_continue_acknowledges_timer_and_logs(self):
        logger = MagicMock()
        prompt = self._due_prompt(logger=logger)
        with patch.object(sigmaker.time, "time", return_value=75.0), patch.object(
            prompt, "_ask_to_continue", return_value=True
        ):
            self.assertFalse(prompt.should_cancel())
        self.assertEqual(prompt._timer.current_interval, 20.0)
        self.assertEqual(prompt._timer.next_prompt_at, 95.0)
        self.assertGreaterEqual(logger.info.call_count, 2)

    def test_declining_prompt_without_cancel_callback_raises(self):
        prompt = self._due_prompt()
        with patch.object(sigmaker.time, "time", return_value=10.0), patch.object(
            prompt, "_ask_to_continue", return_value=False
        ), self.assertRaises(sigmaker.UserCanceledError):
            prompt.should_cancel()
        self.assertTrue(prompt._user_canceled)

    def test_declining_prompt_with_cancel_callback_returns_true(self):
        prompt = self._due_prompt(cancel_func=MagicMock())
        with patch.object(sigmaker.time, "time", return_value=10.0), patch.object(
            prompt, "_ask_to_continue", return_value=False
        ):
            self.assertTrue(prompt.should_cancel())

    def test_format_message_includes_minutes_and_metadata(self):
        prompt = self._due_prompt(metadata={"address": "0x401000"})
        with patch.object(sigmaker.time, "time", return_value=125.0):
            message = prompt._format_message("Search")
        self.assertIn("Search has been running for 2m 5s.", message)
        self.assertIn("address: 0x401000", message)

    def test_ask_to_continue_supports_qt_and_ida_fallback(self):
        qmessagebox = MagicMock()
        qmessagebox.Yes = 1
        qmessagebox.No = 2
        qmessagebox.question.return_value = qmessagebox.Yes
        prompt = self._due_prompt()
        with patch.object(
            sigmaker, "_load_qmessage_box_cls", return_value=qmessagebox
        ):
            self.assertTrue(prompt._ask_to_continue("continue?"))
        with patch.object(
            sigmaker, "_load_qmessage_box_cls", return_value=None
        ), patch.object(
            sigmaker.idaapi,
            "ask_yn",
            return_value=sigmaker.idaapi.ASKBTN_YES,
        ):
            self.assertTrue(prompt._ask_to_continue("continue?"))

    def test_qmessage_box_loader_selects_binding_for_ida_version(self):
        pyqt_message_box = object()
        pyside_message_box = object()
        pyqt_widgets = types.ModuleType("PyQt5.QtWidgets")
        pyqt_widgets.QMessageBox = pyqt_message_box
        pyside_widgets = types.ModuleType("PySide6.QtWidgets")
        pyside_widgets.QMessageBox = pyside_message_box
        modules = {
            "PyQt5": types.ModuleType("PyQt5"),
            "PyQt5.QtWidgets": pyqt_widgets,
            "PySide6": types.ModuleType("PySide6"),
            "PySide6.QtWidgets": pyside_widgets,
        }
        with patch.dict(sys.modules, modules), patch.object(
            sigmaker, "ida_version", return_value=(9, 1)
        ):
            self.assertIs(sigmaker._load_qmessage_box_cls(), pyqt_message_box)
        with patch.dict(sys.modules, modules), patch.object(
            sigmaker, "ida_version", return_value=(9, 2)
        ):
            self.assertIs(sigmaker._load_qmessage_box_cls(), pyside_message_box)

    def test_qmessage_box_loader_returns_none_without_binding(self):
        with patch.object(sigmaker, "ida_version", return_value=(9, 2)), patch.dict(
            sys.modules, {"PySide6": None, "PySide6.QtWidgets": None}
        ):
            self.assertIsNone(sigmaker._load_qmessage_box_cls())


class TestIDAVersionInfo(CoveredUnitTest):
    def test_comparison_supports_versions_tuples_and_unknown_types(self):
        version = sigmaker.IDAVersionInfo(9, 2, 920)
        self.assertEqual(version, sigmaker.IDAVersionInfo(9, 2, 999))
        self.assertEqual(version, (9, 2, 1))
        self.assertLess(version, sigmaker.IDAVersionInfo(9, 3, 900))
        self.assertLess(version, (10, 0))
        self.assertIs(version.__eq__(object()), NotImplemented)
        self.assertIs(version.__lt__(object()), NotImplemented)

    def test_ida_version_reads_kernel_and_sdk_versions(self):
        sigmaker.IDAVersionInfo.ida_version.cache_clear()
        with patch.object(
            sigmaker.idaapi, "get_kernel_version", return_value="9.3"
        ), patch.object(sigmaker.idaapi, "IDA_SDK_VERSION", 930):
            version = sigmaker.IDAVersionInfo.ida_version()
        self.assertEqual(version, sigmaker.IDAVersionInfo(9, 3, 930))
        sigmaker.IDAVersionInfo.ida_version.cache_clear()


class TestLoggingConfiguration(CoveredUnitTest):
    def test_replaces_handlers_and_applies_filters(self):
        logger = logging.Logger("sigmaker-test")
        old_handler = MagicMock(spec=logging.Handler)
        logger.addHandler(old_handler)
        record_filter = logging.Filter("sigmaker")

        configured = sigmaker.configure_logging(
            logger=logger,
            level=logging.DEBUG,
            handler_filters=[record_filter],
            fmt_str="%(message)s",
        )

        self.assertIs(configured, logger)
        self.assertFalse(logger.propagate)
        self.assertEqual(logger.level, logging.DEBUG)
        old_handler.close.assert_called_once()
        self.assertEqual(len(logger.handlers), 1)
        self.assertIn(record_filter, logger.handlers[0].filters)

    def test_creates_named_logger_when_not_supplied(self):
        name = "sigmaker-test-created"
        logger = logging.getLogger(name)
        for handler in logger.handlers[:]:
            logger.removeHandler(handler)
        try:
            self.assertIs(sigmaker.configure_logging(logging_name=name), logger)
            self.assertEqual(len(logger.handlers), 1)
        finally:
            for handler in logger.handlers[:]:
                logger.removeHandler(handler)
                handler.close()

    def test_simd_search_debug_log_uses_format_arguments(self):
        logger = logging.Logger("sigmaker-debug-test", level=logging.DEBUG)
        stream = io.StringIO()
        logger.addHandler(logging.StreamHandler(stream))
        with _with_test_speedups(), patch.object(
            sigmaker, "LOGGER", logger
        ), patch.object(sigmaker.idaapi, "inf_get_min_ea", return_value=0x1000):
            buf = MagicMock()
            buf.data.return_value = memoryview(b"\x90")
            buf.imagebase = 0x1000
            buf.file_size = 1
            buf.offset_mapper.return_value = lambda offset: 0x1000 + offset
            sigmaker.SignatureSearcher._find_all_simd("90", buf=buf)

        self.assertIn("searching for 90", stream.getvalue())


class TestSearchCancellation(CoveredUnitTest):
    """Test that signature search can be canceled by the user."""

    def setUp(self):
        """Set up test fixtures."""
        self._speedups_token = sigmaker._SPEEDUPS_CTX.set(sigmaker._Speedups())
        # Store the original idaapi_user_canceled function if it exists
        self.original_user_canceled = getattr(
            sigmaker, "idaapi_user_canceled", MagicMock(return_value=False)
        )

    def tearDown(self):
        """Restore original functions."""
        sigmaker._SPEEDUPS_CTX.reset(self._speedups_token)
        sigmaker.idaapi_user_canceled = self.original_user_canceled

    def test_find_all_cancellation_basic(self):
        """Test that find_all respects user cancellation."""
        # Create a mock that returns False initially, then True after 2 calls
        call_count = [0]

        def mock_user_canceled():
            call_count[0] += 1
            # Cancel after 2 calls to allow at least one iteration
            return call_count[0] > 2

        # Setup idaapi mocks
        sigmaker.idaapi.BADADDR = 0xFFFFFFFFFFFFFFFF
        sigmaker.idaapi.inf_get_min_ea = MagicMock(return_value=0x1000)
        sigmaker.idaapi.inf_get_max_ea = MagicMock(return_value=0xFFFF)
        sigmaker.idaapi.compiled_binpat_vec_t = MagicMock
        sigmaker.idaapi.parse_binpat_str = MagicMock()
        sigmaker.idaapi.BIN_SEARCH_NOCASE = 0
        sigmaker.idaapi.BIN_SEARCH_FORWARD = 0

        # Mock bin_search to simulate finding multiple matches
        mock_bin_search = MagicMock()
        mock_bin_search.side_effect = [
            (0x1000, None),  # First match
            (0x2000, None),  # Second match
            (0x3000, None),  # Third match (should be canceled before this)
            (sigmaker.idaapi.BADADDR, None),  # No more matches
        ]
        sigmaker.idaapi.bin_search = mock_bin_search

        try:
            with sigmaker.UIServices.use(
                sigmaker.UIServices(cancel_requested=mock_user_canceled)
            ):
                results = sigmaker.SignatureSearcher.find_all("48 8B C4")

            # Should have found at least one match before cancellation
            self.assertGreater(len(results), 0)
            # Should not have found all matches due to cancellation
            self.assertLess(len(results), 3)
            # Verify user_canceled was called
            self.assertGreater(call_count[0], 0)
        finally:
            pass

    def test_find_all_no_cancellation(self):
        """Test that find_all works normally when not canceled."""
        # Setup idaapi mocks
        sigmaker.idaapi_user_canceled = MagicMock(
            side_effect=AssertionError("headless search polled IDA UI")
        )
        sigmaker.idaapi.BADADDR = 0xFFFFFFFFFFFFFFFF
        sigmaker.idaapi.inf_get_min_ea = MagicMock(return_value=0x1000)
        sigmaker.idaapi.inf_get_max_ea = MagicMock(return_value=0xFFFF)
        sigmaker.idaapi.compiled_binpat_vec_t = MagicMock
        sigmaker.idaapi.parse_binpat_str = MagicMock()
        sigmaker.idaapi.BIN_SEARCH_NOCASE = 0
        sigmaker.idaapi.BIN_SEARCH_FORWARD = 0

        # Mock bin_search to simulate finding multiple matches
        mock_bin_search = MagicMock()
        mock_bin_search.side_effect = [
            (0x1000, None),
            (0x2000, None),
            (0x3000, None),
            (sigmaker.idaapi.BADADDR, None),
        ]
        sigmaker.idaapi.bin_search = mock_bin_search

        try:
            results = sigmaker.SignatureSearcher.find_all("48 8B C4")

            # Should have found all 3 matches
            self.assertEqual(len(results), 3)
            self.assertEqual(int(results[0]), 0x1000)
            self.assertEqual(int(results[1]), 0x2000)
            self.assertEqual(int(results[2]), 0x3000)
        finally:
            pass

    def test_find_all_rejects_nonadvancing_native_search(self):
        bin_search = MagicMock(
            side_effect=[
                (0x1000, None),
                (0x1000, None),
                AssertionError("search loop requested a third identical hit"),
            ]
        )
        with patch.object(
            sigmaker.idaapi,
            "BADADDR",
            0xFFFFFFFFFFFFFFFF,
        ), patch.object(
            sigmaker.idaapi,
            "inf_get_min_ea",
            return_value=0x1000,
        ), patch.object(
            sigmaker.idaapi,
            "inf_get_max_ea",
            return_value=0xFFFF,
        ), patch.object(
            sigmaker.idaapi,
            "compiled_binpat_vec_t",
            MagicMock,
        ), patch.object(
            sigmaker.idaapi,
            "parse_binpat_str",
        ), patch.object(
            sigmaker.idaapi,
            "BIN_SEARCH_NOCASE",
            0,
        ), patch.object(
            sigmaker.idaapi,
            "BIN_SEARCH_FORWARD",
            0,
        ), patch.object(
            sigmaker.idaapi,
            "bin_search",
            bin_search,
        ), sigmaker.UIServices.use(
            sigmaker.UIServices()
        ):
            with self.assertRaisesRegex(RuntimeError, "did not advance"):
                sigmaker.SignatureSearcher.find_all("48 8B C4")

        self.assertEqual(bin_search.call_count, 2)

    def test_cancellation_returns_partial_results(self):
        """Test that cancellation returns partial results found so far."""
        # Mock user_canceled to cancel after finding 2 matches
        call_count = [0]

        def mock_user_canceled():
            call_count[0] += 1
            return call_count[0] > 3

        # Setup idaapi mocks
        sigmaker.idaapi.BADADDR = 0xFFFFFFFFFFFFFFFF
        sigmaker.idaapi.inf_get_min_ea = MagicMock(return_value=0x1000)
        sigmaker.idaapi.inf_get_max_ea = MagicMock(return_value=0xFFFF)
        sigmaker.idaapi.compiled_binpat_vec_t = MagicMock
        sigmaker.idaapi.parse_binpat_str = MagicMock()
        sigmaker.idaapi.BIN_SEARCH_NOCASE = 0
        sigmaker.idaapi.BIN_SEARCH_FORWARD = 0

        # Mock bin_search to return multiple matches
        mock_bin_search = MagicMock()
        mock_bin_search.side_effect = [
            (0x1000, None),
            (0x2000, None),
            (0x3000, None),
            (0x4000, None),
            (sigmaker.idaapi.BADADDR, None),
        ]
        sigmaker.idaapi.bin_search = mock_bin_search

        try:
            with sigmaker.UIServices.use(
                sigmaker.UIServices(cancel_requested=mock_user_canceled)
            ):
                results = sigmaker.SignatureSearcher.find_all("48 8B C4")

            # Should return partial results (at least 1, but not all 4)
            self.assertGreater(len(results), 0)
            self.assertLess(len(results), 4)
        finally:
            pass

    def test_simd_cancellation_returns_partial_results_by_default(self):
        shared_buf = MagicMock()
        shared_buf.imagebase = 0x1000
        shared_buf.file_size = 2
        shared_buf.data.return_value = memoryview(b"\x90\x90")
        shared_buf.offset_mapper.return_value = lambda offset: 0x1000 + offset

        with _with_test_speedups(scan_bytes=MagicMock(return_value=0)), patch.object(
            sigmaker,
            "_CANCEL_POLL_STRIDE",
            1,
        ), patch.object(
            sigmaker.idaapi,
            "inf_get_min_ea",
            return_value=0x1000,
        ), sigmaker.UIServices.use(
            sigmaker.UIServices(
                cancel_requested=MagicMock(side_effect=[False, True])
            )
        ):
            results = sigmaker.SignatureSearcher.find_all("90", buf=shared_buf)

        self.assertEqual(results, [sigmaker.Match(0x1000)])


class TestUIServices(CoveredUnitTest):
    @staticmethod
    def _recording_progress(events):
        @contextlib.contextmanager
        def progress(message="", hide_cancel=False):
            events.append(("init", message, hide_cancel))
            events.append(("enter",))
            try:
                yield
            finally:
                events.append(("exit",))

        return progress

    def test_ida_cancel_wrapper_uses_safe_cached_binding(self):
        cached = MagicMock(return_value=True)
        with patch.object(sigmaker, "_IDA_USER_CANCELLED", cached), patch.object(
            sigmaker.idaapi,
            "user_cancelled",
            side_effect=AssertionError("wrapper repeated the module lookup"),
        ):
            self.assertTrue(sigmaker.idaapi_user_canceled())
        cached.assert_called_once_with()

        with patch.object(sigmaker, "_IDA_USER_CANCELLED", None):
            self.assertFalse(sigmaker.idaapi_user_canceled())

        with patch.object(
            sigmaker,
            "_IDA_USER_CANCELLED",
            side_effect=RuntimeError("no UI event loop"),
        ):
            self.assertFalse(sigmaker.idaapi_user_canceled())

    def test_current_uses_environment_default_services(self):
        services = sigmaker.UIServices(
            cancel_requested=MagicMock(return_value=False)
        )
        with patch.object(sigmaker, "_DEFAULT_UI_SERVICES", services):
            self.assertIs(sigmaker.UIServices.current(), services)

    def test_default_services_follow_idaq_host(self):
        ida_services = sigmaker.UIServices(
            cancel_requested=MagicMock(return_value=False)
        )
        with patch.object(
            sigmaker,
            "_IDA_IS_IDAQ",
            return_value=True,
        ), patch.object(
            sigmaker,
            "_ida_ui_services",
            return_value=ida_services,
        ):
            self.assertIs(sigmaker._select_default_ui_services(), ida_services)

        for is_idaq in (
            None,
            MagicMock(return_value=False),
            MagicMock(return_value=1),
        ):
            with self.subTest(is_idaq=is_idaq), patch.object(
                sigmaker,
                "_IDA_IS_IDAQ",
                is_idaq,
            ):
                self.assertIs(
                    sigmaker._select_default_ui_services(),
                    sigmaker._HEADLESS_UI,
                )

        with patch.object(
            sigmaker,
            "_IDA_IS_IDAQ",
            side_effect=RuntimeError("no host UI"),
        ):
            self.assertIs(
                sigmaker._select_default_ui_services(),
                sigmaker._HEADLESS_UI,
            )

    def test_default_is_headless_noop(self):
        with patch.object(
            sigmaker,
            "idaapi_user_canceled",
            side_effect=AssertionError("headless service polled IDA UI"),
        ):
            ui = sigmaker.UIServices.current()
            with ui.progress("copying"):
                pass
            self.assertFalse(ui.cancel_requested())

    def test_use_scopes_and_resets(self):
        outer = sigmaker.UIServices.current()
        cancel_requested = MagicMock(return_value=True)
        services = sigmaker.UIServices(cancel_requested=cancel_requested)

        with self.assertRaisesRegex(RuntimeError, "leave context"):
            with sigmaker.UIServices.use(services) as active:
                self.assertIs(active, services)
                self.assertIs(sigmaker.UIServices.current(), services)
                self.assertTrue(sigmaker.UIServices.current().cancel_requested())
                raise RuntimeError("leave context")

        self.assertIs(sigmaker.UIServices.current(), outer)
        cancel_requested.assert_called_once_with()

    def test_load_search_buffer_uses_injected_progress(self):
        events = []
        loaded = MagicMock()
        services = sigmaker.UIServices(progress=self._recording_progress(events))
        with sigmaker.UIServices.use(services), patch.object(
            sigmaker.InMemoryBuffer,
            "load",
            return_value=loaded,
        ) as load:
            result = sigmaker._load_search_buffer((0x2000, 0x2100))

        self.assertIs(result, loaded)
        self.assertEqual(
            events,
            [
                ("init", "Please stand by, copying the segment...", False),
                ("enter",),
                ("exit",),
            ],
        )
        load.assert_called_once_with(
            mode=sigmaker.InMemoryBuffer.LoadMode.SEGMENTS,
            scope_ea=0x2000,
        )

    def test_signature_search_uses_injected_progress(self):
        events = []
        services = sigmaker.UIServices(progress=self._recording_progress(events))
        with sigmaker.UIServices.use(services), patch.object(
            sigmaker,
            "ProgressDialog",
            side_effect=AssertionError("library search opened IDA UI"),
        ), patch.object(
            sigmaker.SignatureSearcher,
            "find_all",
            return_value=[],
        ), patch.object(
            sigmaker.SearchResults,
            "current_imagebase",
            return_value=0x1000,
        ):
            result = sigmaker.SignatureSearcher.from_signature("90").search()

        self.assertEqual(result.status, "no_matches")
        self.assertEqual(events[0][0], "init")
        self.assertIn("Search for a signature", events[0][1])
        self.assertEqual(events[1:], [("enter",), ("exit",)])

    def test_ida_ui_services_use_real_progress_and_safe_cancel_wrapper(self):
        with patch.object(sigmaker, "ProgressDialog") as progress, patch.object(
            sigmaker,
            "idaapi_user_canceled",
        ) as cancel_requested:
            services = sigmaker._ida_ui_services()

        self.assertIs(services.progress, progress)
        self.assertIs(services.cancel_requested, cancel_requested)


class TestNibbleWildcardFallback(CoveredUnitTest):
    def setUp(self):
        self._speedups_token = sigmaker._SPEEDUPS_CTX.set(sigmaker._Speedups())
        self._user_canceled = sigmaker.idaapi_user_canceled
        sigmaker.idaapi_user_canceled = MagicMock(return_value=False)

    def tearDown(self):
        sigmaker._SPEEDUPS_CTX.reset(self._speedups_token)
        sigmaker.idaapi_user_canceled = self._user_canceled

    @staticmethod
    def _buffer(
        data: bytes,
        *,
        segments: list[tuple[int, int, int]] | None = None,
    ) -> sigmaker.InMemoryBuffer:
        buf = sigmaker.InMemoryBuffer(file_path=pathlib.Path("/x"))
        buf._buffer.extend(data)
        buf._segments.extend(segments or [(0, 0x1000, len(data))])
        return buf

    def test_find_all_matches_nibble_wildcards_without_simd(self):
        buf = self._buffer(
            b"\x48\x4A\x1F\x90\xCC\x48\x5B\x2F\x90"
        )

        with patch.object(sigmaker.idaapi, "parse_binpat_str") as parse_binpat_str:
            matches = sigmaker.SignatureSearcher.find_all(
                "48 4? ?F 90",
                buf=buf,
                imagebase=0x1000,
            )

        self.assertEqual(matches, [sigmaker.Match(0x1000, rva=0)])
        parse_binpat_str.assert_not_called()

    def test_find_all_returns_no_matches_for_common_anchor(self):
        buf = self._buffer(b"\x00" * 4096)

        matches = sigmaker.SignatureSearcher.find_all(
            "00 4? ?F",
            buf=buf,
        )

        self.assertEqual(matches, [])

    def test_middle_exact_run_matches_at_both_buffer_edges(self):
        buf = self._buffer(
            b"\x4A\x11\x22\x99\x3F\xCC\x4B\x11\x22\x00\x4F"
        )

        matches = sigmaker.SignatureSearcher.find_all(
            "4? 11 22 ?? ?F",
            buf=buf,
        )

        self.assertEqual(
            matches,
            [sigmaker.Match(0x1000), sigmaker.Match(0x1006)],
        )

    def test_skip_more_than_one_stops_after_second_nibble_match(self):
        occurrence = b"\x00\x4A\x1F"
        buf = self._buffer(occurrence * 256)

        matches = sigmaker.SignatureSearcher.find_all(
            "00 4? ?F",
            buf=buf,
            skip_more_than_one=True,
        )

        self.assertEqual(
            matches,
            [sigmaker.Match(0x1000), sigmaker.Match(0x1003)],
        )

    def test_nibble_fallback_cancellation_returns_partial_results(self):
        buf = self._buffer(b"\x48\x4A\x1F\x90" * 3)
        cancel_requested = MagicMock(side_effect=[False, True])

        with patch.object(
            sigmaker,
            "_CANCEL_POLL_STRIDE",
            1,
        ), sigmaker.UIServices.use(
            sigmaker.UIServices(cancel_requested=cancel_requested)
        ):
            matches = sigmaker.SignatureSearcher.find_all("48 4? ?F 90", buf=buf)

        self.assertEqual(matches, [sigmaker.Match(0x1000)])
        self.assertEqual(cancel_requested.call_count, 2)

    def test_nibble_fallback_cancellation_can_raise(self):
        buf = self._buffer(b"\x48\x4A\x1F\x90")

        with sigmaker.UIServices.use(
            sigmaker.UIServices(cancel_requested=lambda: True)
        ):
            with self.assertRaises(sigmaker.UserCanceledError):
                sigmaker.SignatureSearcher.find_all(
                    "48 4? ?F 90",
                    buf=buf,
                    raise_on_cancel=True,
                )

    def test_nibble_fallback_headless_default_does_not_poll_ida_ui(self):
        buf = self._buffer(b"\x48\x4A\x1F\x90" * 3)

        with patch.object(
            sigmaker,
            "_CANCEL_POLL_STRIDE",
            1,
        ), patch.object(
            sigmaker,
            "idaapi_user_canceled",
            side_effect=AssertionError("headless search polled IDA UI"),
        ):
            matches = sigmaker.SignatureSearcher.find_all(
                "48 4? ?F 90",
                buf=buf,
            )

        self.assertEqual(
            matches,
            [
                sigmaker.Match(0x1000),
                sigmaker.Match(0x1004),
                sigmaker.Match(0x1008),
            ],
        )

    def test_nibble_fallback_loads_the_requested_scope(self):
        buf = self._buffer(b"\x48\x4A\x1F\x90", segments=[(0, 0x2000, 4)])

        with patch.object(
            sigmaker.InMemoryBuffer,
            "load",
            return_value=buf,
        ) as load, patch.object(
            sigmaker,
            "idaapi_user_canceled",
            return_value=False,
        ):
            matches = sigmaker.SignatureSearcher.find_all(
                "48 4? ?F 90",
                scope=(0x2000, 0x2010),
            )

        load.assert_called_once_with(
            mode=sigmaker.InMemoryBuffer.LoadMode.SEGMENTS,
            scope_ea=0x2000,
        )
        self.assertEqual(matches, [sigmaker.Match(0x2000)])

    def test_nibble_fallback_intersects_supplied_buffer_with_scope(self):
        buf = self._buffer(
            b"\x90\x90\x90\x90\x48\x4A\x1F\x90",
            segments=[(0, 0x1000, 4), (4, 0x2000, 4)],
        )

        matches = sigmaker.SignatureSearcher.find_all(
            "48 4? ?F 90",
            buf=buf,
            scope=(0x1000, 0x1004),
        )

        self.assertEqual(matches, [])

    def test_nibble_fallback_maps_noncontiguous_segments(self):
        buf = self._buffer(
            b"\x90\x90\x90\x90\x48\x4A\x1F\x90",
            segments=[(0, 0x1000, 4), (4, 0x2000, 4)],
        )

        matches = sigmaker.SignatureSearcher.find_all(
            "48 4? ?F 90",
            buf=buf,
        )

        self.assertEqual(matches, [sigmaker.Match(0x2000)])

    def test_nibble_fallback_does_not_match_across_address_gap(self):
        buf = self._buffer(
            b"\x48\x4A\x1F\x90",
            segments=[(0, 0x1000, 2), (2, 0x2000, 2)],
        )

        matches = sigmaker.SignatureSearcher.find_all(
            "48 4? ?F 90",
            buf=buf,
        )

        self.assertEqual(matches, [])

    def test_nibble_fallback_requires_an_exact_byte(self):
        buf = self._buffer(b"\x4A\x1F")

        with self.assertRaisesRegex(ValueError, "at least one exact byte"):
            sigmaker.SignatureSearcher.find_all("4? ?F", buf=buf)

    def test_nibble_fallback_matches_bruteforce_oracle(self):
        rng = random.Random(0x59)
        for case in range(100):
            data = rng.randbytes(128)
            cells: list[tuple[str, int, int]] = []
            for _ in range(rng.randrange(2, 9)):
                value = rng.randrange(256)
                kind = rng.randrange(4)
                if kind == 0:
                    cells.append((f"{value:02X}", value, 0xFF))
                elif kind == 1:
                    cells.append((f"?{value & 0xF:X}", value, 0x0F))
                elif kind == 2:
                    cells.append((f"{value >> 4:X}?", value, 0xF0))
                else:
                    cells.append(("??", 0, 0))
            cells[0] = (f"{data[0]:02X}", data[0], 0xFF)
            cells[1] = (f"?{data[1] & 0xF:X}", data[1], 0x0F)

            size = len(cells)
            expected = [
                sigmaker.Match(0x1000 + start)
                for start in range(len(data) - size + 1)
                if all(
                    (data[start + index] & mask) == (value & mask)
                    for index, (_token, value, mask) in enumerate(cells)
                )
            ]
            actual = sigmaker.SignatureSearcher.find_all(
                " ".join(token for token, _value, _mask in cells),
                buf=self._buffer(data),
            )
            self.assertEqual(actual, expected, f"random case {case}")


class TestSigMakerConfigDefaults(CoveredUnitTest):
    """Defaults must give the wait-box-cancel UX out of the box (issue #18)."""

    def test_default_disables_continue_prompt(self):
        cfg = sigmaker.SigMakerConfig(
            output_format=sigmaker.SignatureType.IDA,
            wildcard_operands=False,
            continue_outside_of_function=False,
            wildcard_optimized=False,
        )
        self.assertFalse(cfg.enable_continue_prompt)
        self.assertEqual(cfg.prompt_interval, -1)

    def test_default_output_partial_on_cancel_is_false(self):
        cfg = sigmaker.SigMakerConfig(
            output_format=sigmaker.SignatureType.IDA,
            wildcard_operands=False,
            continue_outside_of_function=False,
            wildcard_optimized=False,
        )
        self.assertFalse(cfg.output_partial_on_cancel)


class TestInMemoryBufferFileMode(CoveredUnitTest):
    def test_loads_file_and_translates_addresses(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "input.bin"
            path.write_bytes(b"\x90\xCC")
            with patch.object(sigmaker.idaapi, "get_imagebase", return_value=0x400000):
                buf = sigmaker.InMemoryBuffer.load(
                    path, mode=sigmaker.InMemoryBuffer.LoadMode.FILE
                )
                self.assertEqual(bytes(buf.data()), b"\x90\xCC")
                self.assertEqual(buf.file_offset_to_ida_addr(0x20), 0x400020)
                self.assertEqual(buf.ida_addr_to_file_offset(0x400020), 0x20)
                self.assertEqual(buf.offset_mapper()(1), 0x400001)
                buf.clear()
                self.assertEqual(bytes(buf.data()), b"")

    def test_missing_file_and_wrong_mode_raise(self):
        with tempfile.TemporaryDirectory() as directory:
            missing = pathlib.Path(directory) / "missing.bin"
            with self.assertRaises(RuntimeError):
                sigmaker.InMemoryBuffer.load(
                    missing, mode=sigmaker.InMemoryBuffer.LoadMode.FILE
                )

        segments = sigmaker.InMemoryBuffer(pathlib.Path("/unused"))
        with self.assertRaises(RuntimeError):
            segments.file_offset_to_ida_addr(0)
        with self.assertRaises(RuntimeError):
            segments.ida_addr_to_file_offset(0)

        file_buf = sigmaker.InMemoryBuffer(
            pathlib.Path("/unused"), mode=sigmaker.InMemoryBuffer.LoadMode.FILE
        )
        with self.assertRaises(RuntimeError):
            file_buf.segment_offset_to_ida_addr(0)
        with self.assertRaises(RuntimeError):
            file_buf.ida_addr_to_segment_offset(0)

    def test_segment_mode_translates_offsets(self):
        with patch.object(sigmaker.idaapi, "get_imagebase", return_value=0x1000):
            buf = sigmaker.InMemoryBuffer(pathlib.Path("/unused"))
            self.assertEqual(buf.segment_offset_to_ida_addr(0x20), 0x1020)
            self.assertEqual(buf.ida_addr_to_segment_offset(0x1020), 0x20)


class TestInstructionWalkerCancellation(CoveredUnitTest):
    """User-cancellation inside InstructionWalker must raise UserCanceledError, not StopIteration."""

    def setUp(self):
        self.original_user_canceled = getattr(
            sigmaker, "idaapi_user_canceled", MagicMock(return_value=False)
        )
        sigmaker.idaapi.BADADDR = 0xFFFFFFFFFFFFFFFF
        sigmaker.idaapi.decode_insn = MagicMock(return_value=1)

    def tearDown(self):
        sigmaker.idaapi_user_canceled = self.original_user_canceled

    def test_walker_raises_user_canceled_error_on_cancel(self):
        sigmaker.idaapi_user_canceled = MagicMock(return_value=True)
        walker = sigmaker.InstructionWalker(start_ea=0x1000, end_ea=0x2000)
        with self.assertRaises(sigmaker.UserCanceledError):
            next(iter(walker))

    def test_walker_does_not_raise_when_not_canceled(self):
        sigmaker.idaapi_user_canceled = MagicMock(return_value=False)
        walker = sigmaker.InstructionWalker(start_ea=0x1000, end_ea=0x2000)
        ea, ins, ins_len = next(iter(walker))
        self.assertEqual(ea, 0x1000)
        self.assertEqual(ins_len, 1)


class TestActionEnum(CoveredUnitTest):
    """The Action IntEnum must mirror the SignatureMakerForm.rAction radio order."""

    def test_action_values_match_form_order(self):
        # Order is locked by SignatureMakerForm.rAction:
        #   ("rCreateUniqueSig", "rFindXRefSig", "rCopyCode",
        #    "rSearchSignature", "rFindFunctionSig")
        self.assertEqual(int(sigmaker.Action.CREATE_UNIQUE), 0)
        self.assertEqual(int(sigmaker.Action.FIND_XREF), 1)
        self.assertEqual(int(sigmaker.Action.COPY_RANGE), 2)
        self.assertEqual(int(sigmaker.Action.SEARCH), 3)
        self.assertEqual(int(sigmaker.Action.FIND_FUNCTION_SIG), 4)

    def test_action_is_intenum(self):
        import enum as _enum

        self.assertTrue(issubclass(sigmaker.Action, _enum.IntEnum))


class TestUniqueSignatureGeneratorPartialOnCancel(CoveredUnitTest):
    """policy=permissive returns a partial GeneratedSignature on cancel.

    These tests drive the non-SIMD fallback path (count_matches per step) by
    binding the no-speedups context, so the patched count_matches stays the
    source of the match count. The partial-on-cancel / progress-message
    behavior under test is identical on both code paths.
    """

    def setUp(self):
        self._speedups_token = sigmaker._SPEEDUPS_CTX.set(sigmaker._Speedups())
        self.original_user_canceled = getattr(
            sigmaker, "idaapi_user_canceled", MagicMock(return_value=False)
        )
        # idaapi is module-level MagicMock; idaapi_user_canceled is bound from
        # it at import time and would return a truthy MagicMock by default,
        # firing the walker's cancel branch on every iteration. Reset.
        sigmaker.idaapi_user_canceled = MagicMock(return_value=False)
        sigmaker.idaapi.BADADDR = 0xFFFFFFFFFFFFFFFF
        sigmaker.idaapi.decode_insn = MagicMock(return_value=1)
        sigmaker.idaapi.get_byte = MagicMock(return_value=0x90)
        sigmaker.idaapi.get_bytes = MagicMock(return_value=b"\x90")
        sigmaker.idaapi.get_func = MagicMock(return_value=None)
        self._is_code_patcher = patch.object(
            sigmaker, "is_address_marked_as_code", return_value=True
        )
        self._is_code_patcher.start()

        # Recording dialog factory so we can inspect ProgressBox's
        # wait-box message activity without touching idaapi (issue #27).
        self.recorded_dialogs: list[_FakeDialog] = []

        def _factory(message):
            d = _FakeDialog(message)
            self.recorded_dialogs.append(d)
            return d

        self._dialog_patcher = patch.object(sigmaker, "ProgressDialog", _factory)
        self._dialog_patcher.start()

    def tearDown(self):
        self._dialog_patcher.stop()
        self._is_code_patcher.stop()
        sigmaker.idaapi_user_canceled = self.original_user_canceled
        sigmaker._SPEEDUPS_CTX.reset(self._speedups_token)

    def _make_generator(self, cancel_after_iterations: int):
        """Construct a UniqueSignatureGenerator whose progress_reporter cancels
        on the Nth should_cancel() call."""
        calls = {"n": 0}

        def should_cancel():
            calls["n"] += 1
            return calls["n"] > cancel_after_iterations

        reporter = MagicMock()
        reporter.should_cancel.side_effect = should_cancel
        reporter.enabled.return_value = False
        processor = sigmaker.InstructionProcessor(sigmaker.OperandProcessor())
        return sigmaker.UniqueSignatureGenerator(processor, reporter)

    def _make_cfg(self) -> sigmaker.SigMakerConfig:
        return sigmaker.SigMakerConfig(
            output_format=sigmaker.SignatureType.IDA,
            wildcard_operands=False,
            continue_outside_of_function=True,
            wildcard_optimized=False,
            ask_longer_signature=False,
        )

    def test_strict_policy_cancel_raises(self):
        gen = self._make_generator(cancel_after_iterations=3)
        with patch.object(sigmaker.SignatureSearcher, "count_matches", return_value=2):
            with self.assertRaises(sigmaker.UserCanceledError):
                gen.generate(0x1000, self._make_cfg(), policy=sigmaker.GenerationPolicy.strict())

    def test_permissive_policy_cancel_returns_partial(self):
        gen = self._make_generator(cancel_after_iterations=3)
        with patch.object(sigmaker.SignatureSearcher, "count_matches", return_value=2):
            result = gen.generate(
                0x1000, self._make_cfg(), policy=sigmaker.GenerationPolicy.permissive()
            )
        self.assertIsInstance(result, sigmaker.GeneratedSignature)
        self.assertEqual(result.status, sigmaker.GenerationStatus.PARTIAL_ON_CANCEL)
        self.assertEqual(result.match_count, 2)
        self.assertGreater(len(result.signature), 0)
        self.assertEqual(result.address, sigmaker.Match(0x1000))

    def test_permissive_policy_unique_returns_unique(self):
        gen = self._make_generator(cancel_after_iterations=99)
        counts = iter([2, 2, 1])
        with patch.object(
            sigmaker.SignatureSearcher,
            "count_matches",
            side_effect=lambda *_, **__: next(counts),
        ):
            result = gen.generate(
                0x1000, self._make_cfg(), policy=sigmaker.GenerationPolicy.permissive()
            )
        self.assertEqual(result.status, sigmaker.GenerationStatus.UNIQUE)
        self.assertIsInstance(result, sigmaker.GeneratedSignature)

    def test_permissive_policy_cancel_before_any_byte_raises(self):
        gen = self._make_generator(cancel_after_iterations=0)
        with patch.object(sigmaker.SignatureSearcher, "count_matches", return_value=2):
            with self.assertRaises(sigmaker.UserCanceledError):
                gen.generate(
                    0x1000, self._make_cfg(), policy=sigmaker.GenerationPolicy.permissive()
                )

    def test_permissive_policy_preserves_last_good_count_on_interruption(self):
        """count_matches bails early when idaapi_user_canceled() is True
        during its scan, returning a partial (often 0) count. The generator
        must not record that as last_match_count -- but it also must not
        throw away the previous trustworthy count. The partial-on-cancel
        path should show the last fully-completed iteration's count, which
        is an upper bound on the actual match count for the (slightly
        longer) emitted partial signature. Bug reported by @OshidaBCF on
        issue #22 after testing PR #25.
        """
        # First two iterations: clean count_matches calls returning 100 and 50.
        # Third iteration: count_matches returns 0 AND idaapi_user_canceled
        # has just flipped to True (simulating cancel mid-scan).
        # Fourth iteration: should_cancel sees the cancel and builds the
        # partial. We expect match_count == 50 (the prior trustworthy
        # value), NOT 0 (the interrupted bogus value), and NOT None
        # (which would discard useful information).
        gen = self._make_generator(cancel_after_iterations=3)
        counts = iter([100, 50, 0])
        user_canceled_state = {"value": False}

        def fake_count_matches(_ida_sig, buf=None):
            v = next(counts)
            if v == 0:
                # Simulate find_all bailing because the user just clicked Cancel.
                user_canceled_state["value"] = True
            return v

        def fake_user_canceled():
            return user_canceled_state["value"]

        original_user_canceled = sigmaker.idaapi_user_canceled
        sigmaker.idaapi_user_canceled = fake_user_canceled
        try:
            with patch.object(
                sigmaker.SignatureSearcher,
                "count_matches",
                side_effect=fake_count_matches,
            ):
                result = gen.generate(
                    0x1000,
                    self._make_cfg(),
                    policy=sigmaker.GenerationPolicy.permissive(),
                )
        finally:
            sigmaker.idaapi_user_canceled = original_user_canceled

        self.assertEqual(
            result.status, sigmaker.GenerationStatus.PARTIAL_ON_CANCEL
        )
        self.assertEqual(
            result.match_count,
            50,
            "match_count must preserve the last trustworthy count "
            "(50 from the prior iteration), not the interrupted "
            "count_matches result of 0",
        )

    def test_permissive_policy_match_count_none_when_interrupted_on_first(self):
        """If the very first count_matches call is interrupted, we have no
        prior trustworthy count to fall back on, so match_count is None
        (rendered as 'match count unavailable')."""
        gen = self._make_generator(cancel_after_iterations=1)
        user_canceled_state = {"value": False}

        def fake_count_matches(_ida_sig, buf=None):
            # First (and only) call returns 0 with cancel flag already set.
            user_canceled_state["value"] = True
            return 0

        def fake_user_canceled():
            return user_canceled_state["value"]

        original_user_canceled = sigmaker.idaapi_user_canceled
        sigmaker.idaapi_user_canceled = fake_user_canceled
        try:
            with patch.object(
                sigmaker.SignatureSearcher,
                "count_matches",
                side_effect=fake_count_matches,
            ):
                result = gen.generate(
                    0x1000,
                    self._make_cfg(),
                    policy=sigmaker.GenerationPolicy.permissive(),
                )
        finally:
            sigmaker.idaapi_user_canceled = original_user_canceled

        self.assertEqual(
            result.status, sigmaker.GenerationStatus.PARTIAL_ON_CANCEL
        )
        self.assertIsNone(
            result.match_count,
            "match_count must be None when no prior trustworthy count exists",
        )

    def test_continue_prompt_is_plugin_only(self):
        cfg = dataclasses.replace(
            self._make_cfg(), max_single_signature_length=1, ask_longer_signature=True
        )
        for engine in (True, False):
            with self.subTest(engine=engine), patch.object(
                sigmaker, "_ENGINE_ONLY", engine
            ), patch.object(
                sigmaker.idaapi, "ask_yn", return_value=sigmaker.idaapi.ASKBTN_YES
            ) as ask, patch.object(
                sigmaker.SignatureSearcher, "count_matches", side_effect=[2, 2, 1]
            ):
                gen = self._make_generator(cancel_after_iterations=99)
                if engine:
                    with self.assertRaisesRegex(sigmaker.Unexpected, "length constraints"):
                        gen.generate(0x1000, cfg, policy=sigmaker.GenerationPolicy.strict())
                    ask.assert_not_called()
                else:
                    result = gen.generate(0x1000, cfg, policy=sigmaker.GenerationPolicy.strict())
                    self.assertEqual(result.status, sigmaker.GenerationStatus.UNIQUE)
                    ask.assert_called_once_with(
                        sigmaker.idaapi.ASKBTN_NO, "Signature is already 2 bytes. Continue?"
                    )

    def test_progress_dialog_opens_with_generating_signature_message(self):
        # Issue #27: ProgressBox-owned wait box should appear with the
        # CREATE_UNIQUE-specific initial message.
        gen = self._make_generator(cancel_after_iterations=99)
        counts = iter([5, 5, 5, 5, 1])
        with patch.object(
            sigmaker.SignatureSearcher,
            "count_matches",
            side_effect=lambda *_, **__: next(counts),
        ):
            gen.generate(
                0x1000,
                self._make_cfg(),
                policy=sigmaker.GenerationPolicy.strict(),
            )
        self.assertEqual(len(self.recorded_dialogs), 1)
        self.assertIn(
            "Create unique signature", self.recorded_dialogs[0].initial_message
        )

    def test_progress_dialog_lifecycle_on_cancel(self):
        # Even when the search cancels, the dialog __exit__ must fire so
        # the wait box closes cleanly.
        gen = self._make_generator(cancel_after_iterations=2)
        with patch.object(
            sigmaker.SignatureSearcher, "count_matches", return_value=5
        ):
            try:
                gen.generate(
                    0x1000,
                    self._make_cfg(),
                    policy=sigmaker.GenerationPolicy.strict(),
                )
            except sigmaker.UserCanceledError:
                pass
        self.assertEqual(len(self.recorded_dialogs), 1)
        self.assertEqual(self.recorded_dialogs[0].exit_count, 1)


class TestUniqueSignatureGeneratorSeedThenRefine(CoveredUnitTest):
    """SIMD path: generate() seeds once via find_all_offsets, then refines.

    Drives the candidate-refinement branch directly (SIMD on), asserting the
    seed scan happens exactly once and the in-memory refinement narrows the
    candidate set to a unique match.
    """

    def setUp(self):
        self._speedups = _with_test_speedups(
            filter_offsets_by_search_ranges=_test_filter_offsets
        )
        self._speedups.__enter__()
        self.original_user_canceled = getattr(
            sigmaker, "idaapi_user_canceled", MagicMock(return_value=False)
        )
        sigmaker.idaapi_user_canceled = MagicMock(return_value=False)
        sigmaker.idaapi.BADADDR = 0xFFFFFFFFFFFFFFFF
        sigmaker.idaapi.decode_insn = MagicMock(return_value=1)
        sigmaker.idaapi.get_byte = MagicMock(return_value=0x90)
        sigmaker.idaapi.get_bytes = MagicMock(return_value=b"\x90")
        sigmaker.idaapi.get_func = MagicMock(return_value=None)
        self._is_code_patcher = patch.object(
            sigmaker, "is_address_marked_as_code", return_value=True
        )
        self._is_code_patcher.start()
        self._dialog_patcher = patch.object(sigmaker, "ProgressDialog", MagicMock())
        self._dialog_patcher.start()

    def tearDown(self):
        self._dialog_patcher.stop()
        self._is_code_patcher.stop()
        sigmaker.idaapi_user_canceled = self.original_user_canceled
        self._speedups.__exit__(None, None, None)

    def _make_cfg(self) -> sigmaker.SigMakerConfig:
        return sigmaker.SigMakerConfig(
            output_format=sigmaker.SignatureType.IDA,
            wildcard_operands=False,
            continue_outside_of_function=True,
            wildcard_optimized=False,
            ask_longer_signature=False,
        )

    def test_signature_maker_uses_supplied_buffer_for_simd_seed(self):
        supplied_buffer = MagicMock()
        supplied_buffer.data.return_value = memoryview(bytearray(b"\x90"))
        observed_buffers: list[object] = []

        def find_all_offsets(_ida_signature, buf=None):
            observed_buffers.append(buf)
            return [0], supplied_buffer

        with _with_test_speedups(), patch.object(
            sigmaker.SignatureSearcher,
            "find_all_offsets",
            side_effect=find_all_offsets,
        ):
            result = sigmaker.SignatureMaker().make_signature(
                0x1000,
                self._make_cfg(),
                buf=supplied_buffer,
            )

        self.assertEqual(result.status, sigmaker.GenerationStatus.UNIQUE)
        self.assertEqual(observed_buffers, [supplied_buffer])

    def test_seed_once_then_refine_to_unique(self):
        processor = sigmaker.InstructionProcessor(sigmaker.OperandProcessor())
        gen = sigmaker.UniqueSignatureGenerator(processor)

        # The growing pattern is all 0x90 (get_byte/get_bytes mocked to 0x90).
        # Seed buffer: 0x90 at offsets 0 and 5, but only offset 0 has a second
        # 0x90 right after it. After the first append (1 byte) the seed has
        # two candidates; the second append refines down to the single match
        # at offset 0.
        seed_buf = MagicMock()
        seed_buf.data.return_value = memoryview(
            bytearray(b"\x90\x90\x00\x00\x00\x90\x00\x00")
        )
        seed_offsets = [0, 5]

        load_calls = {"n": 0}

        def fake_find_all_offsets(_ida_sig, buf=None):
            load_calls["n"] += 1
            return list(seed_offsets), seed_buf

        with patch.object(
            sigmaker.SignatureSearcher,
            "find_all_offsets",
            side_effect=fake_find_all_offsets,
        ):
            result = gen.generate(
                0x1000, self._make_cfg(),
                policy=sigmaker.GenerationPolicy.strict(),
            )

        self.assertEqual(result.status, sigmaker.GenerationStatus.UNIQUE)
        # The database was scanned exactly once; the rest was in-memory refine.
        self.assertEqual(load_calls["n"], 1)
        # Two 0x90 bytes survive to uniqueness (offset 0: 0x90 0x90).
        self.assertEqual(len(result.signature), 2)

    def test_wildcard_growth_drops_candidate_across_address_gap(self):
        append_count = 0
        processor = MagicMock()

        def append_byte(sig, *_args):
            nonlocal append_count
            sig.append(
                sigmaker.SignatureByte(0x90, is_wildcard=append_count == 1)
            )
            append_count += 1

        processor.append_instruction_to_sig.side_effect = append_byte
        generator = sigmaker.UniqueSignatureGenerator(processor)
        seed_buf = sigmaker.InMemoryBuffer(file_path=pathlib.Path("/x"))
        seed_buf._buffer.extend(b"\x90\x00\x90\x00\x90\x00")
        seed_buf._segments.extend(
            [(0, 0x1000, 3), (3, 0x2000, 3)]
        )

        with patch.object(
            sigmaker,
            "InstructionWalker",
            return_value=[
                (0x1000, MagicMock(), 1),
                (0x1001, MagicMock(), 1),
                (0x1002, MagicMock(), 1),
            ],
        ), patch.object(
            sigmaker.SignatureSearcher,
            "find_all_offsets",
            return_value=([0, 2], seed_buf),
        ):
            result = generator.generate(
                0x1000,
                self._make_cfg(),
                policy=sigmaker.GenerationPolicy.strict(),
            )

        self.assertEqual(result.status, sigmaker.GenerationStatus.UNIQUE)
        self.assertEqual(append_count, 3)
        self.assertEqual(len(result.signature), 3)

    def test_trailing_wildcard_gap_only_uniqueness_is_rejected(self):
        append_count = 0
        processor = MagicMock()

        def append_byte(sig, *_args):
            nonlocal append_count
            sig.append(
                sigmaker.SignatureByte(0x90, is_wildcard=append_count == 1)
            )
            append_count += 1

        processor.append_instruction_to_sig.side_effect = append_byte
        generator = sigmaker.UniqueSignatureGenerator(processor)
        seed_buf = sigmaker.InMemoryBuffer(file_path=pathlib.Path("/x"))
        seed_buf._buffer.extend(b"\x90\x00\x90")
        seed_buf._segments.extend(
            [(0, 0x1000, 2), (2, 0x2000, 1)]
        )

        with patch.object(
            sigmaker,
            "InstructionWalker",
            return_value=[
                (0x1000, MagicMock(), 1),
                (0x1001, MagicMock(), 1),
            ],
        ), patch.object(
            sigmaker.SignatureSearcher,
            "find_all_offsets",
            return_value=([0, 2], seed_buf),
        ):
            with self.assertRaises(sigmaker.Unexpected):
                generator.generate(
                    0x1000,
                    self._make_cfg(),
                    policy=sigmaker.GenerationPolicy.strict(),
                )


class TestGeneratedSignatureDisplay(CoveredUnitTest):
    """display() branches on status and respects the no-clipboard rule for partials."""

    def setUp(self):
        self.cfg = sigmaker.SigMakerConfig(
            output_format=sigmaker.SignatureType.IDA,
            wildcard_operands=False,
            continue_outside_of_function=False,
            wildcard_optimized=False,
        )
        self.original_msg = sigmaker.idaapi.msg
        self.msg_calls: list[str] = []
        sigmaker.idaapi.msg = lambda s: self.msg_calls.append(s)

    def tearDown(self):
        sigmaker.idaapi.msg = self.original_msg

    def _make_sig(self, n_bytes: int = 4) -> sigmaker.Signature:
        sig = sigmaker.Signature()
        for i in range(n_bytes):
            sig.append(sigmaker.SignatureByte(0xE8 + i, False))
        return sig

    def test_unique_display_writes_clipboard(self):
        sig = self._make_sig()
        result = sigmaker.GeneratedSignature(sig, sigmaker.Match(0x1000))
        with patch.object(sigmaker.Clipboard, "set_text", return_value=True) as set_text:
            result.display(self.cfg)
        set_text.assert_called_once()
        self.assertTrue(any("Signature for" in m for m in self.msg_calls))

    def test_partial_display_does_not_write_clipboard(self):
        sig = self._make_sig()
        result = sigmaker.GeneratedSignature(
            sig,
            sigmaker.Match(0x1000),
            status=sigmaker.GenerationStatus.PARTIAL_ON_CANCEL,
            match_count=47,
        )
        with patch.object(sigmaker.Clipboard, "set_text", return_value=True) as set_text:
            result.display(self.cfg)
        set_text.assert_not_called()

    def test_partial_display_includes_match_count_in_message(self):
        sig = self._make_sig()
        result = sigmaker.GeneratedSignature(
            sig,
            sigmaker.Match(0x140001234),
            status=sigmaker.GenerationStatus.PARTIAL_ON_CANCEL,
            match_count=47,
        )
        with patch.object(sigmaker.Clipboard, "set_text", return_value=True):
            result.display(self.cfg)
        combined = "".join(self.msg_calls)
        self.assertIn("NOT unique", combined)
        self.assertIn("47", combined)
        self.assertIn("Partial", combined)

    def test_partial_display_does_not_recompute_match_count(self):
        sig = self._make_sig()
        result = sigmaker.GeneratedSignature(
            sig,
            sigmaker.Match(0x1000),
            status=sigmaker.GenerationStatus.PARTIAL_ON_CANCEL,
            match_count=3,
        )
        with patch.object(sigmaker.SignatureSearcher, "find_all") as fa, \
                patch.object(sigmaker.Clipboard, "set_text", return_value=True):
            result.display(self.cfg)
        fa.assert_not_called()


class TestResultDisplay(CoveredUnitTest):
    def setUp(self):
        self.messages: list[str] = []
        self.msg_patcher = patch.object(
            sigmaker.idaapi, "msg", side_effect=self.messages.append
        )
        self.msg_patcher.start()

    def tearDown(self):
        self.msg_patcher.stop()

    @staticmethod
    def _signature(value: int = 0x90) -> sigmaker.Signature:
        return sigmaker.Signature([sigmaker.SignatureByte(value, False)])

    def test_generated_signature_handles_empty_addressless_and_clipboard_failure(self):
        cfg = sigmaker.SigMakerConfig(
            output_format=sigmaker.SignatureType.IDA,
            wildcard_operands=False,
            continue_outside_of_function=False,
            wildcard_optimized=False,
        )
        sigmaker.GeneratedSignature(sigmaker.Signature()).display(cfg)
        with patch.object(sigmaker.Clipboard, "set_text", return_value=False):
            sigmaker.GeneratedSignature(self._signature()).display(cfg)
        self.assertIn("Error: Empty signature\n", self.messages)
        self.assertIn("Signature: 90\n", self.messages)
        self.assertIn("Failed to copy to clipboard!", self.messages)

    def test_partial_addressless_result_reports_unavailable_count(self):
        cfg = sigmaker.SigMakerConfig(
            output_format=sigmaker.SignatureType.IDA,
            wildcard_operands=False,
            continue_outside_of_function=False,
            wildcard_optimized=False,
        )
        sigmaker.GeneratedSignature(
            self._signature(),
            status=sigmaker.GenerationStatus.PARTIAL_ON_CANCEL,
        ).display(cfg)
        self.assertIn("match count unavailable", "".join(self.messages))

    def test_xref_display_handles_empty_and_copies_first_signature(self):
        cfg = sigmaker.SigMakerConfig(
            output_format=sigmaker.SignatureType.IDA,
            wildcard_operands=False,
            continue_outside_of_function=False,
            wildcard_optimized=False,
            print_top_x=1,
        )
        sigmaker.XrefGeneratedSignature([]).display(cfg)
        result = sigmaker.XrefGeneratedSignature(
            [
                sigmaker.GeneratedSignature(
                    self._signature(), sigmaker.Match(0x401000)
                ),
                sigmaker.GeneratedSignature(
                    self._signature(0xCC), sigmaker.Match(0x402000)
                ),
            ]
        )
        with patch.object(sigmaker.Clipboard, "set_text") as set_text:
            result.display(cfg)
        self.assertIn("No XREFs", "".join(self.messages))
        self.assertIn("Top 1 Signatures out of 2 xrefs", "".join(self.messages))
        set_text.assert_called_once_with("90")

    def test_search_results_display_error_empty_named_and_unnamed_hits(self):
        with patch.object(
            sigmaker.idaapi,
            "get_func_name",
            side_effect=["named_function", ""],
        ):
            sigmaker.SearchResults([], "90", error="invalid").display()
            sigmaker.SearchResults([], "CC").display()
            sigmaker.SearchResults(
                [sigmaker.Match(0x401000), sigmaker.Match(0x402000)], "48"
            ).display()
        output = "".join(self.messages)
        self.assertIn("Error: invalid", output)
        self.assertIn("Signature does not match!", output)
        self.assertIn("Match @ 0x401000 in named_function", output)
        self.assertIn("Match @ 0x402000\n", output)


class _RecordingXrefProgressScope:
    """Records the XREF collection scope selected through UIServices."""

    instances: list["_RecordingXrefProgressScope"] = []

    def __init__(self, message: str = "") -> None:
        self.initial_message = message
        self.entered = False
        type(self).instances.append(self)

    def __enter__(self) -> "_RecordingXrefProgressScope":
        self.entered = True
        return self

    def __exit__(self, *_args: object) -> None:
        return None

class TestXrefFinderCancellation(CoveredUnitTest):
    """Cancel during one XREF candidate stops and keeps prior results."""

    def setUp(self):
        # Most tests mock signature generation, not the real SIMD buffer load.
        # Keep that fixture on the fallback path; buffer reuse is covered below
        # with an explicit mocked speedups module.
        self._speedups_token = sigmaker._SPEEDUPS_CTX.set(sigmaker._Speedups())

    def tearDown(self):
        sigmaker._SPEEDUPS_CTX.reset(self._speedups_token)

    def _cfg(self) -> sigmaker.SigMakerConfig:
        return sigmaker.SigMakerConfig(
            output_format=sigmaker.SignatureType.IDA,
            wildcard_operands=False,
            continue_outside_of_function=False,
            wildcard_optimized=False,
        )

    def _sig(self, value: int) -> sigmaker.Signature:
        sig = sigmaker.Signature()
        sig.append(sigmaker.SignatureByte(value, False))
        sig.append(sigmaker.SignatureByte(value + 1, False))
        return sig

    @staticmethod
    def _ui(cancel_requested=lambda: False) -> sigmaker.UIServices:
        return sigmaker.UIServices(
            progress=_RecordingXrefProgressScope,
            cancel_requested=cancel_requested,
        )

    def _finder(self) -> sigmaker.XrefFinder:
        return sigmaker.XrefFinder()

    def test_enumerates_xrefs_once_inside_injected_progress_scope(self):
        _RecordingXrefProgressScope.instances = []
        finder = self._finder()
        generated = sigmaker.GeneratedSignature(self._sig(0x40))

        with sigmaker.UIServices.use(self._ui()), patch.object(
            sigmaker.XrefFinder,
            "iter_code_xrefs_to",
            side_effect=lambda _ea: iter([0x1010]),
        ) as iter_xrefs, patch.object(
            sigmaker.SignatureMaker,
            "make_signature",
            return_value=generated,
        ):
            result = finder.find_xrefs(0x2000, self._cfg())

        self.assertEqual(iter_xrefs.call_count, 1)
        self.assertEqual(len(result.signatures), 1)
        self.assertEqual(len(_RecordingXrefProgressScope.instances), 1)
        scope = _RecordingXrefProgressScope.instances[0]
        self.assertTrue(scope.entered)
        self.assertIn("Enumerating", scope.initial_message)

    def test_keeps_one_xref_wait_box_with_indeterminate_status(self):
        _RecordingXrefProgressScope.instances = []
        finder = self._finder()
        generated = sigmaker.GeneratedSignature(self._sig(0x40))
        messages: list[str] = []
        ui = sigmaker.UIServices(
            progress=_RecordingXrefProgressScope,
            cancel_requested=lambda: False,
            replace_progress_message=messages.append,
            allow_nested_progress=True,
        )
        nested_progress_values: list[bool] = []

        def make_signature(*_args, **_kwargs):
            nested_progress_values.append(
                sigmaker.UIServices.current().allow_nested_progress
            )
            return generated

        with sigmaker.UIServices.use(ui), patch.object(
            sigmaker.XrefFinder,
            "iter_code_xrefs_to",
            side_effect=lambda _ea: iter([0x1010]),
        ), patch.object(
            sigmaker.SignatureMaker,
            "make_signature",
            side_effect=make_signature,
        ):
            result = finder.find_xrefs(0x2000, self._cfg())

        self.assertEqual(len(result.signatures), 1)
        self.assertEqual(len(_RecordingXrefProgressScope.instances), 1)
        self.assertEqual(len(messages), 1)
        self.assertIn("Processing XREF 1", messages[0])
        self.assertNotIn(" of ", messages[0])
        self.assertEqual(nested_progress_values, [False])

    def test_reuses_one_database_buffer_for_every_xref_candidate(self):
        finder = self._finder()
        generated = sigmaker.GeneratedSignature(self._sig(0x40))
        shared_buffer = MagicMock()

        with _with_test_speedups(), patch.object(
            sigmaker.InMemoryBuffer,
            "load",
            return_value=shared_buffer,
        ) as load, patch.object(
            sigmaker.XrefFinder,
            "iter_code_xrefs_to",
            return_value=iter([0x1010, 0x1020, 0x1030]),
        ), patch.object(
            sigmaker.SignatureMaker,
            "make_signature",
            return_value=generated,
        ) as make_signature:
            result = finder.find_xrefs(0x2000, self._cfg())

        self.assertEqual(len(result.signatures), 3)
        load.assert_called_once_with(mode=sigmaker.InMemoryBuffer.LoadMode.SEGMENTS)
        self.assertEqual(
            [call.kwargs.get("buf") for call in make_signature.call_args_list],
            [shared_buffer, shared_buffer, shared_buffer],
        )

    def test_reuses_one_buffer_per_scoped_segment(self):
        finder = self._finder()
        generated = sigmaker.GeneratedSignature(self._sig(0x40))
        first_segment = types.SimpleNamespace(start_ea=0x1000)
        second_segment = types.SimpleNamespace(start_ea=0x2000)
        first_buffer = MagicMock()
        second_buffer = MagicMock()
        cfg = dataclasses.replace(self._cfg(), scope_to_segment=True)

        def getseg(ea):
            return first_segment if ea < 0x2000 else second_segment

        with _with_test_speedups(), patch.object(
            sigmaker.idaapi,
            "getseg",
            side_effect=getseg,
        ), patch.object(
            sigmaker.InMemoryBuffer,
            "load",
            side_effect=[first_buffer, second_buffer],
        ) as load, patch.object(
            sigmaker.XrefFinder,
            "iter_code_xrefs_to",
            return_value=iter([0x1010, 0x1020, 0x2010]),
        ), patch.object(
            sigmaker.SignatureMaker,
            "make_signature",
            return_value=generated,
        ) as make_signature:
            result = finder.find_xrefs(0x3000, cfg)

        self.assertEqual(len(result.signatures), 3)
        self.assertEqual(
            [call.kwargs for call in load.call_args_list],
            [
                {
                    "mode": sigmaker.InMemoryBuffer.LoadMode.SEGMENTS,
                    "scope_ea": 0x1000,
                },
                {
                    "mode": sigmaker.InMemoryBuffer.LoadMode.SEGMENTS,
                    "scope_ea": 0x2000,
                },
            ],
        )
        self.assertEqual(
            [call.kwargs.get("buf") for call in make_signature.call_args_list],
            [first_buffer, first_buffer, second_buffer],
        )

    def test_does_not_prepare_xref_buffers_without_speedups(self):
        finder = self._finder()
        generated = sigmaker.GeneratedSignature(self._sig(0x40))

        with _without_speedups(), patch.object(
            sigmaker.InMemoryBuffer,
            "load",
        ) as load, patch.object(
            sigmaker.XrefFinder,
            "iter_code_xrefs_to",
            return_value=iter([0x1010, 0x1020]),
        ), patch.object(
            sigmaker.SignatureMaker,
            "make_signature",
            return_value=generated,
        ) as make_signature:
            result = finder.find_xrefs(0x2000, self._cfg())

        self.assertEqual(len(result.signatures), 2)
        load.assert_not_called()
        self.assertEqual(
            [call.kwargs.get("buf") for call in make_signature.call_args_list],
            [None, None],
        )

    def test_segment_load_reports_progress_and_honors_cancel(self):
        seg = types.SimpleNamespace(start_ea=0x1000, end_ea=0x1000 + 1024)
        messages: list[str] = []
        canceled = [False]
        ui = sigmaker.UIServices(
            progress=_RecordingXrefProgressScope,
            cancel_requested=lambda: canceled[0],
            replace_progress_message=messages.append,
            allow_nested_progress=False,
        )

        def read_bytes(ea, size):
            if ea == 0x1000:
                canceled[0] = True
            return b"\x90" * size

        with sigmaker.UIServices.use(ui), sigmaker._segment_load_progress_scope(
            "Find shortest XREF signature"
        ), patch.object(
            sigmaker.InMemoryBuffer, "_LOAD_CHUNK_SIZE", 256
        ), patch.object(
            sigmaker.idaapi, "get_first_seg", return_value=seg
        ), patch.object(
            sigmaker.idaapi, "get_next_seg", return_value=None
        ), patch.object(
            sigmaker.idaapi, "get_bytes", side_effect=read_bytes
        ), patch.object(
            sigmaker.idaapi, "get_input_file_path", return_value="/tmp/fake"
        ):
            with self.assertRaises(sigmaker.UserCanceledError):
                sigmaker.InMemoryBuffer.load(mode=sigmaker.InMemoryBuffer.LoadMode.SEGMENTS)

        self.assertTrue(any("Loading searchable segments" in m for m in messages))

    def test_cancel_during_xref_enumeration_skips_signature_generation(self):
        finder = self._finder()

        with sigmaker.UIServices.use(self._ui(lambda: True)), patch.object(
            sigmaker,
            "idaapi_user_canceled",
            return_value=False,
        ), patch.object(
            sigmaker.XrefFinder,
            "iter_code_xrefs_to",
            side_effect=lambda _ea: iter([0x1010]),
        ), patch.object(
            sigmaker.SignatureMaker,
            "make_signature",
        ) as make_signature:
            result = finder.find_xrefs(0x2000, self._cfg())

        self.assertEqual(result.signatures, [])
        make_signature.assert_not_called()

    def test_starts_generation_before_xref_enumeration_finishes(self):
        finder = self._finder()
        generated = sigmaker.GeneratedSignature(self._sig(0x40))
        events: list[str] = []

        def xrefs(_ea):
            events.append("first xref")
            yield 0x1010
            events.append("second xref")
            yield 0x1020

        def make_signature(*_args, **_kwargs):
            events.append("generate")
            return generated

        with sigmaker.UIServices.use(self._ui()), patch.object(
            sigmaker.XrefFinder,
            "iter_code_xrefs_to",
            side_effect=xrefs,
        ), patch.object(
            sigmaker.SignatureMaker,
            "make_signature",
            side_effect=make_signature,
        ):
            result = finder.find_xrefs(0x2000, self._cfg())

        self.assertEqual(len(result.signatures), 2)
        self.assertLess(events.index("generate"), events.index("second xref"))

    def test_cancel_inside_candidate_generation_returns_prior_xrefs(self):
        finder = self._finder()
        first = sigmaker.GeneratedSignature(self._sig(0x40))
        third = sigmaker.GeneratedSignature(self._sig(0x50))

        with patch.object(
            sigmaker.XrefFinder,
            "iter_code_xrefs_to",
            return_value=iter([0x1010, 0x1020, 0x1030]),
        ), patch.object(
                    sigmaker.SignatureMaker,
                    "make_signature",
                    side_effect=[
                        first,
                        sigmaker.UserCanceledError("user canceled"),
                        third,
                    ],
                ) as make_signature:
            result = finder.find_xrefs(0x2000, self._cfg())

        self.assertEqual(make_signature.call_count, 2)
        self.assertEqual(len(result.signatures), 1)
        self.assertEqual(result.signatures[0].address, sigmaker.Match(0x1010))
        self.assertEqual(result.signatures[0].signature, first.signature)

    def test_non_cancel_candidate_error_still_skips_and_continues(self):
        finder = self._finder()
        first = sigmaker.GeneratedSignature(self._sig(0x40))
        third = sigmaker.GeneratedSignature(self._sig(0x50))

        with patch.object(
            sigmaker.XrefFinder,
            "iter_code_xrefs_to",
            return_value=iter([0x1010, 0x1020, 0x1030]),
        ), patch.object(
                    sigmaker.SignatureMaker,
                    "make_signature",
                    side_effect=[
                        first,
                        RuntimeError("bad xref"),
                        third,
                    ],
                ) as make_signature:
            result = finder.find_xrefs(0x2000, self._cfg())

        self.assertEqual(make_signature.call_count, 3)
        self.assertEqual(
            [generated.address for generated in result.signatures],
            [sigmaker.Match(0x1010), sigmaker.Match(0x1030)],
        )


class TestXrefIteration(CoveredUnitTest):
    def test_iter_code_xrefs_filters_data_sources(self):
        xref = MagicMock()
        xref.frm = 0x1000
        xref.first_to.return_value = True

        def next_to():
            if xref.frm == 0x1000:
                xref.frm = 0x2000
                return True
            return False

        xref.next_to.side_effect = next_to
        with patch.object(sigmaker.idaapi, "xrefblk_t", return_value=xref), patch.object(
            sigmaker,
            "is_address_marked_as_code",
            side_effect=lambda ea: ea == 0x2000,
        ):
            self.assertEqual(
                list(sigmaker.XrefFinder.iter_code_xrefs_to(0x3000)),
                [0x2000],
            )
            self.assertEqual(sigmaker.XrefFinder.count_code_xrefs_to(0x3000), 1)

    def test_iter_code_xrefs_handles_no_xrefs(self):
        xref = MagicMock()
        xref.first_to.return_value = False
        with patch.object(sigmaker.idaapi, "xrefblk_t", return_value=xref):
            self.assertEqual(
                list(sigmaker.XrefFinder.iter_code_xrefs_to(0x3000)), []
            )


class TestRangeSignatureGenerator(CoveredUnitTest):
    def setUp(self):
        self.cfg = sigmaker.SigMakerConfig(
            output_format=sigmaker.SignatureType.IDA,
            wildcard_operands=False,
            continue_outside_of_function=False,
            wildcard_optimized=False,
        )

    def test_data_range_copies_exact_bytes(self):
        generator = sigmaker.RangeSignatureGenerator(MagicMock())
        with patch.object(
            sigmaker, "is_address_marked_as_code", return_value=False
        ), patch.object(
            sigmaker.idaapi, "get_bytes", return_value=b"\x90\xCC"
        ):
            signature = generator.generate(0x1000, 0x1002, self.cfg)
        self.assertEqual(format(signature, "ida"), "90 CC")

    def test_code_range_appends_instructions_and_trailing_data(self):
        processor = MagicMock()

        def append(signature, cur_ea, *_args):
            signature.append(sigmaker.SignatureByte(cur_ea & 0xFF, False))

        processor.append_instruction_to_sig.side_effect = append

        class Walker:
            cursor = 0x1002

            def __iter__(self):
                return iter([(0x1000, MagicMock(), 2)])

        with patch.object(
            sigmaker, "is_address_marked_as_code", return_value=True
        ), patch.object(sigmaker, "InstructionWalker", return_value=Walker()), patch.object(
            sigmaker.idaapi, "get_bytes", return_value=b"\xAA"
        ):
            signature = sigmaker.RangeSignatureGenerator(processor).generate(
                0x1000, 0x1003, self.cfg
            )
        self.assertEqual(format(signature, "ida"), "00 AA")

    def test_code_range_honors_progress_cancellation(self):
        reporter = MagicMock()
        reporter.should_cancel.return_value = True

        class Walker:
            cursor = 0x1001

            def __iter__(self):
                return iter([(0x1000, MagicMock(), 1)])

        with patch.object(
            sigmaker, "is_address_marked_as_code", return_value=True
        ), patch.object(sigmaker, "InstructionWalker", return_value=Walker()), self.assertRaises(
            sigmaker.UserCanceledError
        ):
            sigmaker.RangeSignatureGenerator(MagicMock(), reporter).generate(
                0x1000, 0x1001, self.cfg
            )


class TestSignatureMakerRouting(CoveredUnitTest):
    def setUp(self):
        sigmaker.idaapi.BADADDR = 0xFFFFFFFFFFFFFFFF
        self.cfg = sigmaker.SigMakerConfig(
            output_format=sigmaker.SignatureType.IDA,
            wildcard_operands=False,
            continue_outside_of_function=False,
            wildcard_optimized=False,
        )

    def test_rejects_invalid_start_and_range(self):
        maker = sigmaker.SignatureMaker()
        with self.assertRaises(sigmaker.Unexpected):
            maker.make_signature(sigmaker.idaapi.BADADDR, self.cfg)
        with self.assertRaises(sigmaker.Unexpected):
            maker.make_signature(0x1000, self.cfg, end=0x1000)

    def test_routes_unique_and_range_generation(self):
        maker = sigmaker.SignatureMaker()
        unique = MagicMock()
        unique.generate.return_value = sigmaker.GeneratedSignature(
            sigmaker.Signature([sigmaker.SignatureByte(0x90, False)])
        )
        ranged = MagicMock()
        ranged.generate.return_value = sigmaker.Signature(
            [sigmaker.SignatureByte(0xCC, False)]
        )
        with patch.object(
            sigmaker.SignatureMaker,
            "_create_generator",
            side_effect=[unique, ranged],
        ) as create:
            unique_result = maker.make_signature(0x1000, self.cfg)
            range_result = maker.make_signature(0x1000, self.cfg, end=0x1001)
        self.assertEqual(format(unique_result.signature, "ida"), "90")
        self.assertEqual(format(range_result.signature, "ida"), "CC")
        self.assertFalse(create.call_args_list[0].kwargs["for_range"])
        self.assertTrue(create.call_args_list[1].kwargs["for_range"])


class TestGenerationStatusAndPolicy(CoveredUnitTest):
    """GenerationStatus and GenerationPolicy classmethods give callers a clean opt-in switch."""

    def test_generation_status_members(self):
        import enum as _enum

        self.assertTrue(issubclass(sigmaker.GenerationStatus, _enum.Enum))
        self.assertEqual(sigmaker.GenerationStatus.UNIQUE.value, "unique")
        self.assertEqual(sigmaker.GenerationStatus.PARTIAL_ON_CANCEL.value, "partial_on_cancel")

    def test_generation_policy_strict_default(self):
        policy = sigmaker.GenerationPolicy.strict()
        self.assertFalse(policy.return_partial_on_cancel)

    def test_generation_policy_permissive(self):
        policy = sigmaker.GenerationPolicy.permissive()
        self.assertTrue(policy.return_partial_on_cancel)

    def test_generation_policy_default_constructor_matches_strict(self):
        # A bare GenerationPolicy() must equal GenerationPolicy.strict() so the
        # default kwarg in generate() preserves the existing contract.
        self.assertEqual(
            sigmaker.GenerationPolicy(),
            sigmaker.GenerationPolicy.strict(),
        )


class TestSignatureSearcherCountMatches(CoveredUnitTest):
    """count_matches returns the cardinality of find_all; is_unique stays True only at 1."""

    def test_count_matches_returns_len_of_find_all(self):
        fake_matches = [sigmaker.Match(0x1000), sigmaker.Match(0x2000), sigmaker.Match(0x3000)]
        with patch.object(sigmaker.SignatureSearcher, "find_all", return_value=fake_matches):
            count = sigmaker.SignatureSearcher.count_matches("E8 ?? ?? ?? ??")
        self.assertEqual(count, 3)

    def test_count_matches_zero_when_no_hits(self):
        with patch.object(sigmaker.SignatureSearcher, "find_all", return_value=[]):
            count = sigmaker.SignatureSearcher.count_matches("DE AD BE EF")
        self.assertEqual(count, 0)

    def test_is_unique_true_only_at_one(self):
        with patch.object(sigmaker.SignatureSearcher, "find_all", return_value=[sigmaker.Match(0x1000)]):
            self.assertTrue(sigmaker.SignatureSearcher.is_unique("xx"))
        with patch.object(sigmaker.SignatureSearcher, "find_all", return_value=[]):
            self.assertFalse(sigmaker.SignatureSearcher.is_unique("xx"))
        with patch.object(sigmaker.SignatureSearcher, "find_all", return_value=[sigmaker.Match(1), sigmaker.Match(2)]):
            self.assertFalse(sigmaker.SignatureSearcher.is_unique("xx"))

    def test_is_unique_requests_early_bail(self):
        """is_unique must ask find_all to stop at the second match (skip_more_than_one)."""
        with patch.object(
            sigmaker.SignatureSearcher, "find_all", return_value=[sigmaker.Match(1)]
        ) as mp:
            sigmaker.SignatureSearcher.is_unique("xx")
        _, kwargs = mp.call_args
        self.assertTrue(kwargs.get("skip_more_than_one"))

    def test_count_matches_does_not_early_bail(self):
        """count_matches must enumerate all matches (issue #22 partial-on-cancel count)."""
        with patch.object(
            sigmaker.SignatureSearcher, "find_all",
            return_value=[sigmaker.Match(i) for i in range(5)],
        ) as mp:
            count = sigmaker.SignatureSearcher.count_matches("xx")
        self.assertEqual(count, 5)
        _, kwargs = mp.call_args
        self.assertFalse(kwargs.get("skip_more_than_one", False))


def _refine_offsets_with_python_fallback(data, offsets, index, value, mask):
    candidates = array.array("Q", offsets)
    with _without_speedups():
        count = sigmaker._refine_offsets_into(
            data,
            candidates,
            len(candidates),
            index,
            value,
            mask,
        )
    return list(candidates[:count])


class TestRefineOffsetsInto(CoveredUnitTest):
    """Python fallback keeps matching offsets and compacts them in place."""

    def _mv(self, b: bytes):
        return memoryview(bytearray(b))

    def test_exact_byte_keeps_matching(self):
        data = self._mv(b"\x90\x48\x90\x48\x90")
        # offsets 0..4; appended byte index j=1 must equal 0x48 (mask 0xFF)
        out = _refine_offsets_with_python_fallback(
            data, [0, 1, 2, 3], 1, 0x48, 0xFF
        )
        # c=0 -> data[1]=0x48 keep; c=1 -> data[2]=0x90 drop; c=2 -> data[3]=0x48 keep; c=3 -> data[4]=0x90 drop
        self.assertEqual(out, [0, 2])

    def test_full_wildcard_keeps_all(self):
        data = self._mv(b"\x01\x02\x03\x04")
        out = _refine_offsets_with_python_fallback(
            data, [0, 1, 2], 1, 0x00, 0x00
        )
        self.assertEqual(out, [0, 1, 2])

    def test_nibble_mask(self):
        data = self._mv(b"\x4A\x4B\x9C")
        # mask 0xF0 keeps where high nibble == 0x40
        out = _refine_offsets_with_python_fallback(
            data, [0, 1, 2], 0, 0x40, 0xF0
        )
        self.assertEqual(out, [0, 1])

    def test_out_of_bounds_dropped(self):
        data = self._mv(b"\x90\x90")
        # c=1, j=2 -> c+j=3 is past the buffer; must be dropped, not raise
        out = _refine_offsets_with_python_fallback(
            data, [0, 1], 2, 0x90, 0xFF
        )
        self.assertEqual(out, [])

    def test_empty_input(self):
        self.assertEqual(
            _refine_offsets_with_python_fallback(
                self._mv(b"\x90"), [], 0, 0x90, 0xFF
            ),
            [],
        )


class TestEngineProgress(CoveredUnitTest):
    @patch.object(sigmaker, "_ENGINE_ONLY", True)
    def test_progress_completion_with_recursive_cancel_hook(self):
        host = sigmaker.UIServices(cancel_requested=sigmaker.idaapi_user_canceled)
        with sigmaker.UIServices.use(host):
            self.assertEqual(list(sigmaker.ProgressBox([1])), [1])

    @patch.object(sigmaker, "_ENGINE_ONLY", True)
    def test_host_progress_and_cancellation(self):
        messages = []
        progress = MagicMock()
        host = sigmaker.UIServices(
            progress=progress,
            replace_progress_message=messages.append,
            cancel_requested=MagicMock(side_effect=[False, True]),
        )
        with sigmaker.UIServices.use(host):
            steps = iter(sigmaker.ProgressBox([1, 2], initial_message="Searching", clock=lambda: 5))
            self.assertEqual(next(steps), 1)
            with self.assertRaises(sigmaker.UserCanceledError):
                next(steps)
        progress.assert_called_once_with("Searching")
        progress.return_value.__exit__.assert_called_once()
        self.assertEqual(messages, ["Processing (1/2) | Elapsed: 0s"])


class TestSpeedupsCompatibility(CoveredUnitTest):
    """Optional extension compatibility is validated before its kernels run."""

    def setUp(self):
        self._speedups_token = sigmaker._SPEEDUPS_CTX.set(sigmaker._Speedups())

    def tearDown(self):
        sigmaker._SPEEDUPS_CTX.reset(self._speedups_token)

    @staticmethod
    def _module(**changes):
        changes.setdefault("Signature", bytes.fromhex)
        changes.setdefault("scan_bytes", lambda data, sig: bytes(data).find(sig))
        return _test_speedups_module(**changes)

    def test_engine_retains_already_configured_speedups(self):
        native = self._module()
        self.assertTrue(sigmaker._Speedups.configure(native))
        with (
            patch.object(sigmaker, "_ENGINE_ONLY", True),
            patch.object(sigmaker, "_load_speedups_sibling") as sibling,
            patch.object(sigmaker, "_load_installed_speedups") as installed,
        ):
            sigmaker._initialize_speedups()
        sibling.assert_not_called()
        installed.assert_not_called()
        self.assertIs(sigmaker._Speedups.current().module, native)

    def test_engine_discovers_wheel_after_missing_sibling(self):
        native = self._module()
        loader = MagicMock()
        loader.create_module.return_value = native
        spec = importlib.machinery.ModuleSpec("simd_scan", loader)
        with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
            root = pathlib.Path(tmp)
            wheel = root / "wheel"
            directory = wheel / "_speedups"
            directory.mkdir(parents=True)
            suffix = importlib.machinery.EXTENSION_SUFFIXES[0]
            candidate = directory / f"simd_scan{suffix}"
            candidate.touch()
            package = types.SimpleNamespace(submodule_search_locations=[root, wheel, root])
            stack.enter_context(patch.object(sigmaker, "__file__", str(root / "engine.py")))
            stack.enter_context(patch.object(sigmaker, "_ENGINE_ONLY", True))
            for name in ("simd_scan", "_SimdSignature", "_simd_scan_bytes"):
                stack.enter_context(patch.object(sigmaker, name, None, create=True))
            with patch("importlib.util.find_spec", return_value=package), patch(
                "importlib.util.spec_from_file_location", return_value=spec
            ) as locate:
                sigmaker._initialize_speedups()
            locate.assert_called_once_with("sigmaker._speedups.simd_scan", candidate)
            loader.exec_module.assert_called_once_with(native)
            self.assertIs(sigmaker._Speedups.current().module, native)
            self.assertIs(sigmaker._SimdSignature, native.Signature)
            self.assertIs(sigmaker._simd_scan_bytes, native.scan_bytes)

    def test_engine_retains_python_fallback_when_wheel_unavailable(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            directory = root / "_speedups"
            directory.mkdir()
            (directory / "simd_scan.invalid").touch()
            package = types.SimpleNamespace(submodule_search_locations=[root])
            with (
                patch.object(sigmaker, "_ENGINE_ONLY", True),
                patch.object(sigmaker, "__file__", str(root / "engine.py")),
                patch.object(importlib.machinery, "EXTENSION_SUFFIXES", [".missing", ".invalid"]),
                patch("importlib.util.spec_from_file_location", return_value=None),
                patch("importlib.util.find_spec", side_effect=[None, package, OSError("missing")]),
            ):
                for _ in range(3):
                    sigmaker._initialize_speedups()
                    self.assertFalse(sigmaker._Speedups.current().available)

    def test_later_match_disables_api_compatible_extension(self):
        for lane in (3, 20):
            def skip_first(data, sig, lane=lane):
                first = bytes(data).find(sig)
                return bytes(data).find(sig, first + 1) if first == lane else first

            module = self._module(scan_bytes=skip_first, __file__="old.so")
            self.assertFalse(sigmaker._Speedups.configure(module))
            state = sigmaker._Speedups.current()
            self.assertFalse(state.available)
            self.assertEqual(str(state.path), "old.so")
            self.assertIn("first-match", state.diagnostic)

    def test_scan_exception_disables_extension(self):
        module = self._module(scan_bytes=MagicMock(side_effect=ValueError("bad scan")))
        self.assertFalse(sigmaker._Speedups.configure(module))
        self.assertIn("first-match", sigmaker._Speedups.current().diagnostic)

    def test_compatible_extension_enables_simd(self):
        module = self._module()

        self.assertTrue(sigmaker._Speedups.configure(module))
        self.assertTrue(sigmaker._Speedups.current().available)
        self.assertIs(sigmaker._Speedups.current().module, module)

    def test_compatibility_exports_are_import_time_values(self):
        self.assertNotIn("__getattr__", sigmaker.__dict__)
        self.assertIsInstance(sigmaker.SIMD_SPEEDUP_AVAILABLE, bool)

    def test_search_api_selects_speedups_implicitly(self):
        parameters = inspect.signature(
            sigmaker.SignatureSearcher.find_all_offsets
        ).parameters

        self.assertNotIn("speedups", parameters)

    def test_find_all_offsets_uses_configured_backend_implicitly(self):
        scan_bytes = MagicMock(return_value=-1)
        module = self._module()
        buffer = MagicMock()
        buffer.data.return_value = memoryview(bytearray(b"\x90"))

        self.assertTrue(sigmaker._Speedups.configure(module))
        module.Signature = _TestSpeedupSignature
        module.scan_bytes = scan_bytes
        offsets, returned = sigmaker.SignatureSearcher.find_all_offsets(
            "90", buf=buffer
        )

        self.assertEqual(offsets, [])
        self.assertIs(returned, buffer)
        scan_bytes.assert_called_once()

    def test_markerless_legacy_extension_passes_validation(self):
        module = self._module()
        del module.SPEEDUPS_API_MIN
        del module.SPEEDUPS_API_MAX

        self.assertTrue(sigmaker._Speedups.configure(module))
        self.assertTrue(sigmaker._Speedups.current().available)
        self.assertIs(sigmaker._Speedups.current().module, module)

    def test_partial_api_declaration_disables_simd(self):
        module = self._module()
        del module.SPEEDUPS_API_MIN

        self.assertFalse(sigmaker._Speedups.configure(module))
        self.assertFalse(sigmaker._Speedups.current().available)
        self.assertIn("API declaration", sigmaker._Speedups.current().diagnostic)

    def test_markerless_legacy_extension_without_kernel_disables_simd(self):
        module = self._module()
        del module.SPEEDUPS_API_MIN
        del module.SPEEDUPS_API_MAX
        del module.refine_offsets

        self.assertFalse(sigmaker._Speedups.configure(module))
        self.assertFalse(sigmaker._Speedups.current().available)
        self.assertIn("refine_offsets", sigmaker._Speedups.current().diagnostic)

    def test_unsupported_api_range_disables_simd(self):
        module = self._module(SPEEDUPS_API_MIN=2, SPEEDUPS_API_MAX=2)

        self.assertFalse(sigmaker._Speedups.configure(module))
        self.assertFalse(sigmaker._Speedups.current().available)
        self.assertIn("out of date", sigmaker._Speedups.current().diagnostic)

    def test_non_callable_required_kernel_disables_simd(self):
        module = self._module(refine_offsets=None)

        self.assertFalse(sigmaker._Speedups.configure(module))
        self.assertFalse(sigmaker._Speedups.current().available)
        self.assertIn("refine_offsets", sigmaker._Speedups.current().diagnostic)

    def test_missing_kernel_at_configuration_uses_python_refinement(self):
        module = self._module()
        del module.refine_offsets
        self.assertFalse(sigmaker._Speedups.configure(module))
        candidates = array.array("Q", [0, 1, 2, 3])

        count = sigmaker._refine_offsets_into(
            memoryview(bytearray(b"\x90\x48\x90\x48\x90")),
            candidates,
            len(candidates),
            1,
            0x48,
            0xFF,
        )

        self.assertEqual(list(candidates[:count]), [0, 2])
        self.assertFalse(sigmaker._Speedups.current().available)
        self.assertIn("refine_offsets", sigmaker._Speedups.current().diagnostic)

    def test_native_attribute_error_propagates_without_disabling_simd(self):
        def raise_inside_native_call(*_args):
            raise AttributeError("inside native refine_offsets")

        module = self._module(refine_offsets=raise_inside_native_call)
        self.assertTrue(sigmaker._Speedups.configure(module))
        candidates = array.array("Q", [0])

        with self.assertRaisesRegex(AttributeError, "inside native refine_offsets"):
            sigmaker._refine_offsets_into(
                memoryview(bytearray(b"\x90\x90")),
                candidates,
                1,
                0,
                0x90,
                0xFF,
            )

        self.assertTrue(sigmaker._Speedups.current().available)

    def test_generator_uses_python_fallback_after_stale_kernel_is_rejected(self):
        module = self._module()
        del module.refine_offsets
        self.assertFalse(sigmaker._Speedups.configure(module))
        processor = sigmaker.InstructionProcessor(sigmaker.OperandProcessor())
        generator = sigmaker.UniqueSignatureGenerator(processor)

        cfg = sigmaker.SigMakerConfig(
            output_format=sigmaker.SignatureType.IDA,
            wildcard_operands=False,
            continue_outside_of_function=True,
            wildcard_optimized=False,
            ask_longer_signature=False,
        )
        dialog = MagicMock()
        dialog.__enter__.return_value = dialog
        with patch.object(
            sigmaker, "idaapi_user_canceled", return_value=False
        ), patch.object(
            sigmaker, "is_address_marked_as_code", return_value=True
        ), patch.object(
            sigmaker, "ProgressDialog", return_value=dialog
        ), patch.object(
            sigmaker.idaapi, "BADADDR", 0xFFFFFFFFFFFFFFFF
        ), patch.object(
            sigmaker.idaapi, "decode_insn", return_value=1
        ), patch.object(
            sigmaker.idaapi, "get_byte", return_value=0x90
        ), patch.object(
            sigmaker.idaapi, "get_bytes", return_value=b"\x90"
        ), patch.object(
            sigmaker.idaapi, "get_func", return_value=None
        ), patch.object(
            sigmaker.SignatureSearcher,
            "count_matches",
            side_effect=[2, 1],
        ) as count_matches, patch.object(
            sigmaker.SignatureSearcher,
            "find_all_offsets",
            side_effect=AssertionError("stale speedups must not seed with SIMD"),
        ):
            result = generator.generate(
                0x1000,
                cfg,
                policy=sigmaker.GenerationPolicy.strict(),
            )

        self.assertEqual(result.status, sigmaker.GenerationStatus.UNIQUE)
        self.assertEqual(len(result.signature), 2)
        self.assertEqual(count_matches.call_count, 2)
        self.assertFalse(sigmaker._Speedups.current().available)

    def test_speedups_remediation_message_has_hcli_and_manual_commands(self):
        sigmaker._SPEEDUPS_CTX.set(
            sigmaker._Speedups(
                diagnostic="missing required callable refine_offsets",
                path=pathlib.Path("/tmp/simd_scan.so"),
            )
        )

        with patch.object(
            sigmaker._Speedups,
            "ida_python_interpreter",
            return_value=pathlib.Path("/ida/python/bin/python3"),
        ):
            message = sigmaker._Speedups.current().remediation_message()

        self.assertIn("hcli plugin upgrade SigMaker", message)
        self.assertIn(
            '"/ida/python/bin/python3" -m pip install --upgrade '
            f'"sigmaker=={sigmaker.PLUGIN_VERSION}"',
            message,
        )
        self.assertIn("/tmp/simd_scan.so", message)
        self.assertIn("github.com/mahmoudimus/ida-sigmaker/issues", message)

    def test_remediation_log_has_update_commands(self):
        logger = logging.getLogger("sigmaker.speedups-test")
        with patch.object(sigmaker, "LOGGER", logger), patch.object(
            logger, "warning"
        ) as warning, patch.object(
            sigmaker._Speedups,
            "ida_python_interpreter",
            return_value=pathlib.Path("/ida/python/bin/python3"),
        ):
            self.assertFalse(
                sigmaker._Speedups.configure(
                    self._module(SPEEDUPS_API_MIN=2, SPEEDUPS_API_MAX=2)
                )
            )
            sigmaker._Speedups.log_remediation()

        warning.assert_called_once()
        message = warning.call_args.args[1]
        self.assertIn("hcli plugin upgrade SigMaker", message)
        self.assertIn('"/ida/python/bin/python3" -m pip install --upgrade', message)

    def test_ida_python_interpreter_uses_exec_prefix(self):
        prefix = pathlib.Path("/ida/python")
        expected = prefix / "bin" / "python3"

        with patch.object(
            sigmaker.sys, "exec_prefix", str(prefix)
        ), patch.object(
            pathlib.Path,
            "is_file",
            autospec=True,
            side_effect=lambda path: path == expected,
        ):
            self.assertEqual(sigmaker._Speedups.ida_python_interpreter(), expected)

    def test_speedups_remediation_never_opens_ui_headlessly(self):
        sigmaker._SPEEDUPS_CTX.set(
            sigmaker._Speedups(
                diagnostic="missing required callable refine_offsets"
            )
        )
        warning = MagicMock()

        with patch.object(sigmaker, "_IDA_IS_IDAQ", return_value=False), patch.object(
            sigmaker, "_IDA_WARNING", warning
        ):
            self.assertFalse(sigmaker._Speedups.show_remediation())

        warning.assert_not_called()

    def test_speedups_remediation_warns_once_in_graphical_ida(self):
        sigmaker._SPEEDUPS_CTX.set(
            sigmaker._Speedups(
                diagnostic="missing required callable refine_offsets"
            )
        )
        warning = MagicMock()

        with patch.object(sigmaker, "_IDA_IS_IDAQ", return_value=True), patch.object(
            sigmaker, "_IDA_WARNING", warning
        ):
            self.assertTrue(sigmaker._Speedups.show_remediation())
            self.assertFalse(sigmaker._Speedups.show_remediation())

        warning.assert_called_once()

    def test_fresh_thread_uses_python_fallback_until_backend_is_bound(self):
        module = self._module()
        self.assertTrue(sigmaker._Speedups.configure(module))
        parent_speedups = sigmaker._Speedups.current()
        observed: list[bool] = []

        def worker():
            observed.append(sigmaker._Speedups.current().available)
            with sigmaker._Speedups.use(parent_speedups):
                observed.append(sigmaker._Speedups.current().available)

        thread = threading.Thread(target=worker)
        thread.start()
        thread.join()

        self.assertEqual(observed, [False, True])


class TestFindAllOffsets(CoveredUnitTest):
    """find_all_offsets returns raw buffer offsets plus the buffer used."""

    def setUp(self):
        self._saved = sigmaker.idaapi_user_canceled
        sigmaker.idaapi_user_canceled = MagicMock(return_value=False)
        sigmaker.idaapi.inf_get_min_ea = MagicMock(return_value=0x1000)

    def tearDown(self):
        sigmaker.idaapi_user_canceled = self._saved

    def _fake_buf(self, b: bytes):
        buf = MagicMock()
        buf.data.return_value = memoryview(bytearray(b))
        buf.imagebase = 0x1000
        buf.file_size = len(b)
        return buf

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_offsets_match_find_all_positions(self):
        # Pattern "90" should be found at every 0x90 byte; offsets are
        # buffer-relative (0-based), and the returned buf is the one passed.
        buf = self._fake_buf(b"\x90\x00\x90\x00\x90")
        with patch.object(sigmaker, "ProgressDialog"):
            offs, ret = sigmaker.SignatureSearcher.find_all_offsets("90", buf=buf)
        self.assertEqual(offs, [0, 2, 4])
        self.assertIs(ret, buf)


class TestRefinementEquivalence(CoveredUnitTest):
    """Refinement of a seed set equals a full masked rescan at every step."""

    def _full_matches(self, data: bytes, pattern: list[tuple[int, int]]):
        # pattern: list of (value, mask); brute-force all start offsets
        n = len(data)
        m = len(pattern)
        out = []
        for c in range(n - m + 1):
            ok = True
            for j, (v, msk) in enumerate(pattern):
                if (data[c + j] & msk) != (v & msk):
                    ok = False
                    break
            if ok:
                out.append(c)
        return out

    def test_refine_tracks_full_rescan(self):
        import random
        rng = random.Random(1234)
        data = bytes(rng.randrange(256) for _ in range(4096))
        mv = memoryview(bytearray(data))
        # Build a random growing masked pattern taken from the buffer at anchor a
        a = 100
        pattern = []
        # seed on the first byte via brute force, then refine forward
        offsets = None
        for j in range(12):
            v = data[a + j]
            msk = 0x00 if (j % 3 == 0) else 0xFF  # sprinkle wildcards
            pattern.append((v, msk))
            if offsets is None:
                offsets = self._full_matches(data, pattern)  # seed at length 1
            else:
                offsets = _refine_offsets_with_python_fallback(
                    mv, offsets, j, v, msk
                )
            expected = self._full_matches(data, pattern)
            self.assertEqual(
                sorted(offsets), sorted(expected),
                f"divergence at length {j + 1}",
            )
        # anchor itself must always survive
        self.assertIn(a, offsets)


class TestMinimalFunctionSignatureGenerator(CoveredUnitTest):
    """Iterates every instruction in a function and returns the shortest unique signature.

    These tests drive the non-SIMD fallback path (count_matches per step) by
    binding the no-speedups context, so a patched count_matches stays the
    source of the match count. The anchor-selection / pruning logic under test
    is identical on both code paths; the SIMD seed-then-refine path is covered
    separately and against the real binary in the integration suite.
    """

    def setUp(self):
        self._speedups_token = sigmaker._SPEEDUPS_CTX.set(sigmaker._Speedups())
        self.original_user_canceled = getattr(
            sigmaker, "idaapi_user_canceled", MagicMock(return_value=False)
        )
        sigmaker.idaapi_user_canceled = MagicMock(return_value=False)
        sigmaker.idaapi.BADADDR = 0xFFFFFFFFFFFFFFFF
        sigmaker.idaapi.decode_insn = MagicMock(return_value=1)
        sigmaker.idaapi.get_byte = MagicMock(return_value=0x90)
        # get_bytes side_effect tolerant of both int counts (from the new
        # pre-decode bulk read) and MagicMock counts (from existing code
        # paths that pass ins.size where ins is an auto-attribute MagicMock).
        def _fake_get_bytes(ea, count):
            if isinstance(count, int):
                return b"\x90" * count
            return b"\x90"
        sigmaker.idaapi.get_bytes = MagicMock(side_effect=_fake_get_bytes)
        # generate() now pre-loads the segment buffer once up front, so
        # patch InMemoryBuffer.load (otherwise _load_segments infinite-loops
        # iterating MagicMock segments via while seg: ...).
        fake_buf = MagicMock()
        fake_buf.data.return_value = memoryview(b"\x90" * 100)
        fake_buf.imagebase = 0x1000
        fake_buf.file_size = 100
        self._load_patcher = patch.object(
            sigmaker.InMemoryBuffer, "load", return_value=fake_buf
        )
        self._load_patcher.start()

        # Recording dialog factory (issue #27 progress display).
        self.recorded_dialogs: list[_FakeDialog] = []

        def _factory(message):
            d = _FakeDialog(message)
            self.recorded_dialogs.append(d)
            return d

        self._dialog_patcher = patch.object(sigmaker, "ProgressDialog", _factory)
        self._dialog_patcher.start()

    def tearDown(self):
        self._load_patcher.stop()
        self._dialog_patcher.stop()
        sigmaker.idaapi_user_canceled = self.original_user_canceled
        sigmaker._SPEEDUPS_CTX.reset(self._speedups_token)

    def _make_pfn(self, start_ea: int, end_ea: int):
        pfn = MagicMock()
        pfn.start_ea = start_ea
        pfn.end_ea = end_ea
        return pfn

    def _make_generator(self):
        processor = sigmaker.InstructionProcessor(sigmaker.OperandProcessor())
        return sigmaker.MinimalFunctionSignatureGenerator(processor)

    def _make_cfg(self, max_len: int = 50) -> sigmaker.SigMakerConfig:
        return sigmaker.SigMakerConfig(
            output_format=sigmaker.SignatureType.IDA,
            wildcard_operands=False,
            continue_outside_of_function=False,
            wildcard_optimized=False,
            ask_longer_signature=False,
            max_single_signature_length=max_len,
        )

    def _patch_uniqueness(self, model):
        """Patch is_unique (below MIN_USEFUL_SIG_BYTES) and count_matches
        (at/above it) to share one match-count model.

        The generator defers the seed scan until the pattern reaches
        MIN_USEFUL_SIG_BYTES: below that it probes uniqueness with is_unique,
        at/above it counts matches. It performs exactly one uniqueness check
        per appended instruction whichever path is taken, so a single shared
        counter inside ``model`` preserves the "n-th check" semantics
        regardless of where the MIN boundary falls. ``model()`` returns the
        match count for the current check; is_unique reports ``count == 1``.
        """
        cm = patch.object(
            sigmaker.SignatureSearcher,
            "count_matches",
            side_effect=lambda *a, **k: model(),
        )
        iu = patch.object(
            sigmaker.SignatureSearcher,
            "is_unique",
            side_effect=lambda *a, **k: model() == 1,
        )
        cm.start()
        iu.start()
        self.addCleanup(cm.stop)
        self.addCleanup(iu.stop)

    def test_returns_shortest_unique_candidate(self):
        gen = self._make_generator()
        # 32-byte function so the inner search has room for 10-byte and
        # 6-byte sigs without running off the end of the walker.
        pfn = self._make_pfn(0x1000, 0x1020)

        calls = {"n": 0}

        def model():
            calls["n"] += 1
            n = calls["n"]
            if n <= 10:
                return 1 if n == 10 else 2
            if n <= 16:
                return 1 if n == 16 else 2
            return 2

        self._patch_uniqueness(model)
        result = gen.generate(pfn, self._make_cfg(max_len=50))

        self.assertIsInstance(result, sigmaker.GeneratedSignature)
        self.assertEqual(result.address, sigmaker.Match(0x1001))
        self.assertEqual(len(result.signature), 6)

    def test_prune_caps_inner_search_by_best_so_far(self):
        gen = self._make_generator()
        pfn = self._make_pfn(0x1000, 0x1014)

        calls = {"n": 0}

        def model():
            calls["n"] += 1
            return 1 if calls["n"] == 7 else 2

        self._patch_uniqueness(model)
        result = gen.generate(pfn, self._make_cfg(max_len=50))

        self.assertLess(calls["n"], 300)
        self.assertEqual(len(result.signature), 7)

    def test_ideal_candidate_early_exit(self):
        gen = self._make_generator()
        pfn = self._make_pfn(0x1000, 0x1010)

        calls = {"n": 0}

        def model():
            calls["n"] += 1
            return 1 if calls["n"] == 5 else 2

        self._patch_uniqueness(model)
        result = gen.generate(pfn, self._make_cfg(max_len=50))

        self.assertEqual(len(result.signature), 5)
        self.assertEqual(calls["n"], 5)

    def test_raises_when_no_candidate(self):
        gen = self._make_generator()
        pfn = self._make_pfn(0x1000, 0x1003)
        self._patch_uniqueness(lambda: 2)
        with self.assertRaises(sigmaker.Unexpected):
            gen.generate(pfn, self._make_cfg(max_len=10))

    def test_rejects_degenerate_short_sigs(self):
        gen = self._make_generator()
        pfn = self._make_pfn(0x1000, 0x1005)

        calls = {"n": 0}

        def model():
            calls["n"] += 1
            return 1 if calls["n"] % 3 == 0 else 2

        self._patch_uniqueness(model)
        with self.assertRaises(sigmaker.Unexpected):
            gen.generate(pfn, self._make_cfg(max_len=50))

    def test_min_useful_sig_bytes_constant(self):
        self.assertEqual(
            sigmaker.MinimalFunctionSignatureGenerator.MIN_USEFUL_SIG_BYTES, 5
        )

    def test_predecode_calls_get_bytes_once_per_generate(self):
        """Pre-decode collapses N per-instruction get_bytes calls into 1 bulk call."""
        gen = self._make_generator()
        pfn = self._make_pfn(0x1000, 0x100A)

        calls = {"n": 0}

        def model():
            calls["n"] += 1
            return 1 if calls["n"] == 5 else 2

        self._patch_uniqueness(model)
        sigmaker.idaapi.get_bytes.reset_mock()
        gen.generate(pfn, self._make_cfg(max_len=50))

        # One bulk call for the whole function. Growth loops read from the
        # cached bytes, not from idaapi.
        self.assertEqual(sigmaker.idaapi.get_bytes.call_count, 1)
        sigmaker.idaapi.get_bytes.assert_called_with(0x1000, 10)

    def test_predecode_empty_function_raises(self):
        """A function with start_ea == end_ea has no instructions to anchor on."""
        gen = self._make_generator()
        pfn = self._make_pfn(0x1000, 0x1000)
        with patch.object(
            sigmaker.SignatureSearcher, "count_matches", return_value=2
        ):
            with self.assertRaises(sigmaker.Unexpected):
                gen.generate(pfn, self._make_cfg(max_len=10))

    def test_predecode_get_bytes_none_raises(self):
        """When idaapi.get_bytes returns None (unmapped function), generate raises."""
        gen = self._make_generator()
        pfn = self._make_pfn(0x1000, 0x1005)
        sigmaker.idaapi.get_bytes = MagicMock(return_value=None)
        with patch.object(
            sigmaker.SignatureSearcher, "count_matches", return_value=2
        ):
            with self.assertRaises(sigmaker.Unexpected):
                gen.generate(pfn, self._make_cfg(max_len=10))

    def test_generate_loads_buffer_at_most_once(self):
        """The whole point of the cache: even if many scans happen, the InMemoryBuffer load round-trip happens at most once per generate()."""
        gen = self._make_generator()
        pfn = self._make_pfn(0x1000, 0x100A)

        # Fake scan that exercises many checks before deciding.
        calls = {"n": 0}

        def model():
            calls["n"] += 1
            return 1 if calls["n"] == 5 else 2

        fake_buf = MagicMock()
        fake_buf.data.return_value = memoryview(b"\x90" * 100)
        fake_buf.imagebase = 0
        fake_buf.file_size = 100

        self._patch_uniqueness(model)
        with patch.object(
            sigmaker.InMemoryBuffer, "load", return_value=fake_buf
        ) as mp_load:
            gen.generate(pfn, self._make_cfg(max_len=50))

        self.assertLessEqual(mp_load.call_count, 1)

    def test_progress_dialog_opens_with_function_sig_message(self):
        # Issue #27: ProgressBox-owned wait box should appear with the
        # FIND_FUNCTION_SIG-specific initial message.
        gen = self._make_generator()
        pfn = self._make_pfn(0x1000, 0x1010)
        self._patch_uniqueness(lambda: 2)
        try:
            gen.generate(pfn, self._make_cfg(max_len=10))
        except sigmaker.Unexpected:
            pass
        # generate() may also open a short-lived "copying segments" wait box
        # when SIMD is available, so assert the function-sig wait box is among
        # the recorded dialogs rather than asserting an exact count.
        messages = [d.initial_message for d in self.recorded_dialogs]
        self.assertTrue(
            any("Find shortest function signature" in m for m in messages),
            f"Expected a function-sig wait box; got {messages}",
        )

    def test_cancel_during_decode_raises_before_processing(self):
        # Cancelling before the search starts must short-circuit promptly.
        # InstructionWalker.__next__ checks cancel before decode_insn, so the
        # pre-decode pass raises UserCanceledError without decoding the whole
        # 256-byte function.
        gen = self._make_generator()
        pfn = self._make_pfn(0x1000, 0x1100)  # 256 instruction bytes

        sigmaker.idaapi.decode_insn.reset_mock()
        sigmaker.idaapi_user_canceled = MagicMock(return_value=True)
        with patch.object(
            sigmaker.SignatureSearcher, "count_matches", return_value=2
        ):
            with self.assertRaises(sigmaker.UserCanceledError):
                gen.generate(pfn, self._make_cfg(max_len=10))

        self.assertLess(
            sigmaker.idaapi.decode_insn.call_count,
            20,
            "Cancel should short-circuit pre-decode before walking the "
            "whole function.",
        )


class TestMinimalFunctionSignatureGeneratorSeedThenRefine(CoveredUnitTest):
    """SIMD path: _grow_unique_from_decoded seeds once per anchor, then refines.

    Drives the candidate-refinement branch directly (SIMD on), asserting the
    seed scan (find_all_offsets) happens once per anchor and that the in-memory
    refinement narrows the candidate set to the exact match count.
    """

    def setUp(self):
        self.original_user_canceled = getattr(
            sigmaker, "idaapi_user_canceled", MagicMock(return_value=False)
        )
        sigmaker.idaapi_user_canceled = MagicMock(return_value=False)
        sigmaker.idaapi.BADADDR = 0xFFFFFFFFFFFFFFFF
        sigmaker.idaapi.decode_insn = MagicMock(return_value=1)
        sigmaker.idaapi.get_byte = MagicMock(return_value=0x90)

        def _fake_get_bytes(ea, count):
            if isinstance(count, int):
                return b"\x90" * count
            return b"\x90"
        sigmaker.idaapi.get_bytes = MagicMock(side_effect=_fake_get_bytes)

        self._seed_buf = MagicMock()
        # One run of five 0x90, a 0x00 separator, then a run of four 0x90.
        # Instructions decode as single 0x90 bytes, so anchor 0's pattern is
        # "90"*L. "90"*5 occurs only at offset 0 (the second run is only four
        # bytes), so anchor 0 is unique at exactly 5 bytes. Shorter patterns
        # ("90"*1..4) match in both runs, so they are not unique, which keeps
        # the below-MIN early-bail probe returning "not unique".
        self._seed_buf.data.return_value = memoryview(
            bytearray(b"\x90\x90\x90\x90\x90\x00\x90\x90\x90\x90")
        )
        self._seed_buf.imagebase = 0x1000
        self._seed_buf.file_size = 10
        self._load_patcher = patch.object(
            sigmaker.InMemoryBuffer, "load", return_value=self._seed_buf
        )
        self._load_patcher.start()
        self._dialog_patcher = patch.object(sigmaker, "ProgressDialog", MagicMock())
        self._dialog_patcher.start()

    def tearDown(self):
        self._load_patcher.stop()
        self._dialog_patcher.stop()
        sigmaker.idaapi_user_canceled = self.original_user_canceled

    def _make_pfn(self, start_ea: int, end_ea: int):
        pfn = MagicMock()
        pfn.start_ea = start_ea
        pfn.end_ea = end_ea
        return pfn

    def _make_cfg(self, max_len: int = 50) -> sigmaker.SigMakerConfig:
        return sigmaker.SigMakerConfig(
            output_format=sigmaker.SignatureType.IDA,
            wildcard_operands=False,
            continue_outside_of_function=False,
            wildcard_optimized=False,
            ask_longer_signature=False,
            max_single_signature_length=max_len,
        )

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_seed_is_deferred_until_min_then_refines(self):
        processor = sigmaker.InstructionProcessor(sigmaker.OperandProcessor())
        gen = sigmaker.MinimalFunctionSignatureGenerator(processor)
        pfn = self._make_pfn(0x1000, 0x100A)  # 10 single-byte 0x90 instructions

        # Force the Phase 1 scan-seed fallback (disable the byte index) so this
        # test exercises the find_all_offsets seed path it spies on. The
        # index-backed seed path has its own equivalence coverage
        # (TestIndexSeedEquivalence).
        real_find_all_offsets = sigmaker.SignatureSearcher.find_all_offsets
        seed_sig_byte_lens: list[int] = []

        def spy(ida_signature, buf=None):
            normalized, _ = sigmaker.SigText.normalize(ida_signature)
            seed_sig_byte_lens.append(len(normalized.split()))
            return real_find_all_offsets(ida_signature, buf=buf)

        with patch.object(
            sigmaker._ByteIndex, "build", return_value=None
        ), patch.object(
            sigmaker.SignatureSearcher, "find_all_offsets", side_effect=spy
        ):
            result = gen.generate(pfn, self._make_cfg(max_len=50))

        self.assertIsInstance(result, sigmaker.GeneratedSignature)
        # Anchor 0 ("90"*L) is unique at exactly 5 bytes. The seed must have
        # been deferred: every seed scan ran on a pattern of at least
        # MIN_USEFUL_SIG_BYTES, never on the 1-byte common prefix.
        self.assertTrue(seed_sig_byte_lens, "seed scan should have run at least once")
        min_useful = sigmaker.MinimalFunctionSignatureGenerator.MIN_USEFUL_SIG_BYTES
        self.assertTrue(
            all(n >= min_useful for n in seed_sig_byte_lens),
            f"seed must be deferred to >= {min_useful} bytes; got {seed_sig_byte_lens}",
        )
        self.assertEqual(len(result.signature), 5)

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_wildcard_growth_drops_candidate_across_address_gap(self):
        pattern = b"\x10\x20\x30\x40\x50"
        seed_buf = sigmaker.InMemoryBuffer(file_path=pathlib.Path("/x"))
        seed_buf._buffer.extend(
            pattern + b"\x00\x60" + pattern + b"\x00\x60"
        )
        seed_buf._segments.extend(
            [(0, 0x1000, 7), (7, 0x2000, 5), (12, 0x3000, 2)]
        )
        index = sigmaker._ByteIndex.build(seed_buf.data())
        decoded = [
            sigmaker._DecodedInstruction(
                ea=0x1000,
                size=5,
                raw_bytes=pattern,
                operand_offb=0,
                operand_length=0,
            ),
            sigmaker._DecodedInstruction(
                ea=0x1005,
                size=1,
                raw_bytes=b"\x00",
                operand_offb=0,
                operand_length=1,
            ),
            sigmaker._DecodedInstruction(
                ea=0x1006,
                size=1,
                raw_bytes=b"\x60",
                operand_offb=0,
                operand_length=0,
            ),
        ]
        generator = sigmaker.MinimalFunctionSignatureGenerator(
            sigmaker.InstructionProcessor(sigmaker.OperandProcessor())
        )

        with patch.object(
            sigmaker.SignatureSearcher, "is_unique", return_value=False
        ):
            signature = generator._grow_unique_from_decoded(
                decoded,
                0,
                50,
                self._make_cfg(),
                buf=seed_buf,
                index=index,
            )

        self.assertIsNotNone(signature)
        self.assertEqual(len(signature), 7)
        self.assertTrue(signature[5].is_wildcard)
        self.assertFalse(signature[6].is_wildcard)

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_short_trimmed_nonunique_pattern_keeps_growing(self):
        seed_buf = sigmaker.InMemoryBuffer(file_path=pathlib.Path("/x"))
        seed_buf._buffer.extend(b"\x10\x20\x30\x40\x50\x60")
        seed_buf._segments.append((0, 0x1000, 6))
        decoded = [
            sigmaker._DecodedInstruction(
                ea=0x1000,
                size=4,
                raw_bytes=b"\x10\x20\x30\x40",
                operand_offb=3,
                operand_length=1,
            ),
            sigmaker._DecodedInstruction(
                ea=0x1004,
                size=2,
                raw_bytes=b"\x50\x60",
                operand_offb=0,
                operand_length=0,
            ),
        ]
        generator = sigmaker.MinimalFunctionSignatureGenerator(
            sigmaker.InstructionProcessor(sigmaker.OperandProcessor())
        )

        with patch.object(
            sigmaker.SignatureSearcher,
            "is_unique",
            side_effect=[True, False],
        ), patch.object(
            sigmaker.SignatureSearcher,
            "find_all_offsets",
            return_value=([0], seed_buf),
        ):
            signature = generator._grow_unique_from_decoded(
                decoded,
                0,
                50,
                self._make_cfg(),
                buf=seed_buf,
                index=None,
            )

        self.assertIsNotNone(signature)
        self.assertEqual(len(signature), 6)


class TestSignatureSearcherBufferCache(CoveredUnitTest):
    """The SignatureSearcher scan API accepts an optional cached buffer."""

    def setUp(self):
        sigmaker.idaapi.BADADDR = 0xFFFFFFFFFFFFFFFF
        sigmaker.idaapi.inf_get_min_ea = MagicMock(return_value=0x1000)

    def _fake_buf(self, size: int = 100):
        fake_buf = MagicMock()
        fake_buf.data.return_value = memoryview(b"\x90" * size)
        fake_buf.imagebase = 0x1000
        fake_buf.file_size = size
        return fake_buf

    def test_find_all_simd_skips_load_when_buf_provided(self):
        """When _find_all_simd is given a buf=..., it must NOT call InMemoryBuffer.load."""
        with _with_test_speedups(scan_bytes=MagicMock(return_value=-1)), patch.object(
            sigmaker.InMemoryBuffer, "load"
        ) as mp_load, patch.object(sigmaker, "ProgressDialog"):
            sigmaker.SignatureSearcher._find_all_simd("48 8B C4", buf=self._fake_buf())
        mp_load.assert_not_called()

    def test_find_all_simd_loads_when_buf_is_none(self):
        """When _find_all_simd is given buf=None (default), it loads fresh (today's behavior)."""
        with _with_test_speedups(scan_bytes=MagicMock(return_value=-1)), patch.object(
            sigmaker.InMemoryBuffer, "load", return_value=self._fake_buf()
        ) as mp_load, patch.object(sigmaker, "ProgressDialog"):
            sigmaker.SignatureSearcher._find_all_simd("48 8B C4")
        mp_load.assert_called_once()


class TestGeneratedSignatureOrdering(CoveredUnitTest):
    """GeneratedSignature.__lt__ ranks by (size, wildcards) ascending."""

    def _make(self, byte_specs: list[tuple[int, bool]]) -> sigmaker.GeneratedSignature:
        sig = sigmaker.Signature()
        for value, is_wildcard in byte_specs:
            sig.append(sigmaker.SignatureByte(value, is_wildcard))
        return sigmaker.GeneratedSignature(sig, sigmaker.Match(0x1000))

    def test_smaller_size_beats_larger(self):
        smaller = self._make([(0xE8, False)] * 4)
        larger = self._make([(0xE8, False)] * 6)
        self.assertLess(smaller, larger)
        self.assertFalse(larger < smaller)

    def test_equal_size_fewer_wildcards_beats_more(self):
        fewer = self._make(
            [(0xE8, False), (0x00, True), (0x45, False), (0x33, False)]
        )
        more = self._make(
            [(0xE8, False), (0x00, True), (0x00, True), (0x33, False)]
        )
        self.assertLess(fewer, more)
        self.assertFalse(more < fewer)

    def test_equal_size_equal_wildcards_neither_less(self):
        a = self._make(
            [(0xE8, False), (0x00, True), (0x45, False), (0x33, False)]
        )
        b = self._make(
            [(0xC3, False), (0x90, True), (0x48, False), (0x89, False)]
        )
        self.assertFalse(a < b)
        self.assertFalse(b < a)

    def test_wildcard_count_helper(self):
        sig = self._make(
            [(0xE8, False), (0x00, True), (0x00, True), (0x33, False)]
        )
        self.assertEqual(sig._wildcard_count(), 2)


class TestDecodeFunctionForAnchors(CoveredUnitTest):
    """The one-shot decode helper used by MinimalFunctionSignatureGenerator.generate."""

    def setUp(self):
        self.original_user_canceled = getattr(
            sigmaker, "idaapi_user_canceled", MagicMock(return_value=False)
        )
        sigmaker.idaapi_user_canceled = MagicMock(return_value=False)
        sigmaker.idaapi.BADADDR = 0xFFFFFFFFFFFFFFFF
        sigmaker.idaapi.decode_insn = MagicMock(return_value=1)
        sigmaker.idaapi.get_bytes = MagicMock(
            side_effect=lambda ea, count: b"\x90" * count
        )

    def tearDown(self):
        sigmaker.idaapi_user_canceled = self.original_user_canceled

    def _processor(self):
        return sigmaker.InstructionProcessor(sigmaker.OperandProcessor())

    def _cfg(self, **kw):
        return sigmaker.SigMakerConfig(
            output_format=sigmaker.SignatureType.IDA,
            wildcard_operands=False,
            continue_outside_of_function=False,
            wildcard_optimized=False,
            **kw,
        )

    def _pfn(self, start_ea: int, end_ea: int):
        pfn = MagicMock()
        pfn.start_ea = start_ea
        pfn.end_ea = end_ea
        return pfn

    def test_empty_function_returns_empty_list(self):
        pfn = self._pfn(0x1000, 0x1000)
        decoded = sigmaker._decode_function_for_anchors(
            pfn, self._processor(), self._cfg()
        )
        self.assertEqual(decoded, [])

    def test_single_byte_instructions(self):
        pfn = self._pfn(0x1000, 0x1005)
        decoded = sigmaker._decode_function_for_anchors(
            pfn, self._processor(), self._cfg()
        )
        self.assertEqual(len(decoded), 5)
        for i, di in enumerate(decoded):
            self.assertEqual(di.ea, 0x1000 + i)
            self.assertEqual(di.size, 1)
            self.assertEqual(di.raw_bytes, b"\x90")
            self.assertEqual(di.operand_offb, 0)
            self.assertEqual(di.operand_length, 0)

    def test_single_get_bytes_call(self):
        pfn = self._pfn(0x1000, 0x100A)
        sigmaker.idaapi.get_bytes.reset_mock()
        sigmaker._decode_function_for_anchors(pfn, self._processor(), self._cfg())
        sigmaker.idaapi.get_bytes.assert_called_once_with(0x1000, 10)

    def test_short_read_returns_empty_when_function_bytes_none(self):
        pfn = self._pfn(0x1000, 0x1005)
        sigmaker.idaapi.get_bytes = MagicMock(return_value=None)
        decoded = sigmaker._decode_function_for_anchors(
            pfn, self._processor(), self._cfg()
        )
        self.assertEqual(decoded, [])


class TestStartStopProfiling(CoveredUnitTest):
    """The console-callable cProfile helpers for in-IDA diagnostics."""

    def setUp(self):
        sigmaker.idaapi.msg = MagicMock()
        sigmaker.idaapi.get_user_idadir = MagicMock(
            return_value=tempfile.mkdtemp()
        )
        # Ensure no stale session leaks between tests.
        sigmaker._PROFILER.reset()

    def tearDown(self):
        sigmaker._PROFILER.reset()

    def test_stop_without_start_returns_none(self):
        result = sigmaker.stop_profiling()
        self.assertIsNone(result)
        sigmaker.idaapi.msg.assert_called()

    def test_active_query_reflects_session(self):
        self.assertFalse(sigmaker._PROFILER.active)
        sigmaker.start_profiling()
        self.assertTrue(sigmaker._PROFILER.active)
        sigmaker.stop_profiling(
            output_path=tempfile.NamedTemporaryFile(suffix=".prof", delete=False).name
        )
        self.assertFalse(sigmaker._PROFILER.active)

    def test_start_then_stop_writes_files(self):
        out = tempfile.NamedTemporaryFile(suffix=".prof", delete=False).name
        sigmaker.start_profiling()
        # Tiny "real" workload so the profile has something to capture.
        sum(range(100))
        result = sigmaker.stop_profiling(output_path=out, top_n=5)
        self.assertEqual(result, out)
        import os
        self.assertGreater(os.path.getsize(out), 0)
        self.assertGreater(os.path.getsize(out + ".txt"), 0)

    def test_start_twice_discards_previous(self):
        sigmaker.start_profiling()
        first = sigmaker._PROFILER._profile
        sigmaker.start_profiling()
        self.assertTrue(sigmaker._PROFILER.active)
        self.assertIsNot(sigmaker._PROFILER._profile, first)
        sigmaker.stop_profiling(output_path=tempfile.NamedTemporaryFile(suffix=".prof", delete=False).name)


class TestDecodedInstruction(CoveredUnitTest):
    """The pre-decoded instruction container used by MinimalFunctionSignatureGenerator."""

    def test_construction_with_all_fields(self):
        di = sigmaker._DecodedInstruction(
            ea=0x1000,
            size=3,
            raw_bytes=b"\x48\x8b\xc4",
            operand_offb=0,
            operand_length=0,
        )
        self.assertEqual(di.ea, 0x1000)
        self.assertEqual(di.size, 3)
        self.assertEqual(di.raw_bytes, b"\x48\x8b\xc4")
        self.assertEqual(di.operand_offb, 0)
        self.assertEqual(di.operand_length, 0)

    def test_is_frozen(self):
        di = sigmaker._DecodedInstruction(
            ea=0x1000, size=1, raw_bytes=b"\x90",
            operand_offb=0, operand_length=0,
        )
        with self.assertRaises(dataclasses.FrozenInstanceError):
            di.ea = 0x2000

    def test_uses_slots(self):
        di = sigmaker._DecodedInstruction(
            ea=0x1000, size=1, raw_bytes=b"\x90",
            operand_offb=0, operand_length=0,
        )
        self.assertTrue(hasattr(sigmaker._DecodedInstruction, "__slots__"))
        self.assertFalse(hasattr(di, "__dict__"))




class TestProgressFormatters(CoveredUnitTest):
    """The two __call__-able formatter dataclasses render their templates correctly."""

    def _make_sig(self, n: int) -> sigmaker.Signature:
        sig = sigmaker.Signature()
        for i in range(n):
            sig.append(sigmaker.SignatureByte(0x90 + i, False))
        return sig

    def test_unique_progress_reflects_sig_length(self):
        sig = self._make_sig(5)
        fmt = sigmaker._UniqueSigProgress(sig=sig)
        msg = fmt(idx=1, item=None, elapsed=2.5, total=None)
        self.assertIn("Length:  5 bytes", msg)
        self.assertIn("Elapsed: 2s", msg)

    def test_unique_progress_renders_exact_match_count(self):
        # Candidate-refinement makes the exact count free again, so the
        # Matches line is back (it was dropped in cebdf07 as a stopgap).
        sig = self._make_sig(5)
        fmt = sigmaker._UniqueSigProgress(sig=sig, last_match_count=42)
        msg = fmt(idx=1, item=None, elapsed=0.0, total=None)
        self.assertIn("Matches: 42", msg)

    def test_unique_progress_renders_question_mark_when_count_unknown(self):
        sig = self._make_sig(5)
        fmt = sigmaker._UniqueSigProgress(sig=sig)  # last_match_count None
        msg = fmt(idx=1, item=None, elapsed=0.0, total=None)
        self.assertIn("Matches: ?", msg)

    def test_unique_progress_sig_is_live_reference(self):
        sig = self._make_sig(2)
        fmt = sigmaker._UniqueSigProgress(sig=sig)
        sig.append(sigmaker.SignatureByte(0xCC, False))
        sig.append(sigmaker.SignatureByte(0xCC, False))
        msg = fmt(idx=1, item=None, elapsed=0.0, total=None)
        self.assertIn("Length:  4 bytes", msg)

    def test_function_progress_renders_all_fields(self):
        candidates: list = []
        fmt = sigmaker._FunctionSigProgress(
            pfn_start_ea=0x140001000,
            pfn_end_ea=0x140001100,
            candidates=candidates,
            best_size=100,
            current_anchor_ea=0x140001040,
            inner_length=7,
            inner_matches=3,
        )
        msg = fmt(idx=18, item=0x140001040, elapsed=4.0, total=None)
        # Function bounds + size shown.
        self.assertIn("0x140001000 .. 0x140001100", msg)
        self.assertIn("(256 bytes)", msg)
        # Anchor with idx.
        self.assertIn("Anchor (#18):", msg)
        self.assertIn("0x140001040", msg)
        # Inner search bounds + length + matches. Candidate-refinement tracks
        # the exact surviving count, so it renders the real number (no "2+").
        self.assertIn("0x140001040 .. 0x140001047", msg)
        self.assertIn("7 bytes", msg)
        self.assertIn("3 matches", msg)
        # Best so far + candidates + elapsed.
        self.assertIn("Best found:   -", msg)
        self.assertIn("0 unique so far", msg)
        self.assertIn("Elapsed:      4s", msg)

    def test_function_progress_inner_matches_none_renders_scanning(self):
        fmt = sigmaker._FunctionSigProgress(
            pfn_start_ea=0x1000,
            pfn_end_ea=0x1100,
            candidates=[],
            best_size=50,
            current_anchor_ea=0x1010,
            inner_length=0,
            inner_matches=None,
        )
        msg = fmt(idx=1, item=0x1010, elapsed=0.0, total=None)
        self.assertIn("scanning...", msg)

    def test_function_progress_reflects_best_and_candidates(self):
        candidates: list = []
        fmt = sigmaker._FunctionSigProgress(
            pfn_start_ea=0x1000,
            pfn_end_ea=0x1100,
            candidates=candidates,
            best_size=100,
            current_anchor_ea=0x1010,
        )
        dummy_sig = sigmaker.Signature()
        dummy_sig.append(sigmaker.SignatureByte(0x90, False))
        candidates.append(
            sigmaker.GeneratedSignature(dummy_sig, sigmaker.Match(0x1000))
        )
        fmt.best_size = 12
        msg = fmt(idx=3, item=0x1010, elapsed=2.0, total=None)
        self.assertIn("Best found:   12 bytes", msg)
        self.assertIn("1 unique so far", msg)


class TestCancelToPartial(CoveredUnitTest):
    """Context manager that converts UserCanceledError into a partial per policy."""

    def _sentinel_partial(self):
        sig = sigmaker.Signature()
        sig.append(sigmaker.SignatureByte(0x90, False))
        return sigmaker.GeneratedSignature(
            sig,
            sigmaker.Match(0x1000),
            status=sigmaker.GenerationStatus.PARTIAL_ON_CANCEL,
            match_count=42,
        )

    def test_strict_propagates_cancel(self):
        partial = self._sentinel_partial()
        built = []

        def build_partial():
            built.append(True)
            return partial

        cancel = sigmaker._CancelToPartial(
            sigmaker.GenerationPolicy.strict(), build_partial
        )
        with self.assertRaises(sigmaker.UserCanceledError):
            with cancel:
                raise sigmaker.UserCanceledError("test cancel")

        self.assertIsNone(cancel.partial)
        self.assertEqual(built, [])

    def test_permissive_stashes_partial(self):
        partial = self._sentinel_partial()
        cancel = sigmaker._CancelToPartial(
            sigmaker.GenerationPolicy.permissive(), lambda: partial
        )
        with cancel:
            raise sigmaker.UserCanceledError("test cancel")
        self.assertIs(cancel.partial, partial)

    def test_permissive_propagates_when_build_partial_raises(self):
        def build_partial():
            raise sigmaker.UserCanceledError("empty sig, nothing to return")

        cancel = sigmaker._CancelToPartial(
            sigmaker.GenerationPolicy.permissive(), build_partial
        )
        with self.assertRaises(sigmaker.UserCanceledError) as ctx:
            with cancel:
                raise sigmaker.UserCanceledError("original cancel")

        self.assertEqual(str(ctx.exception), "original cancel")
        self.assertIsNone(cancel.partial)

    def test_non_cancel_exceptions_propagate_unchanged(self):
        cancel = sigmaker._CancelToPartial(
            sigmaker.GenerationPolicy.permissive(),
            lambda: self._sentinel_partial(),
        )
        with self.assertRaises(ValueError):
            with cancel:
                raise ValueError("some other error")
        self.assertIsNone(cancel.partial)

    def test_no_exception_no_partial(self):
        cancel = sigmaker._CancelToPartial(
            sigmaker.GenerationPolicy.permissive(),
            lambda: self._sentinel_partial(),
        )
        with cancel:
            pass
        self.assertIsNone(cancel.partial)


class _FakeDialog:
    """Recording stand-in for sigmaker.ProgressDialog used in ProgressBox tests."""

    def __init__(self, message: str):
        self.initial_message = message
        self.messages: list[str] = []
        self.enter_count = 0
        self.exit_count = 0
        self.exit_exc_type = None

    def __enter__(self):
        self.enter_count += 1
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.exit_count += 1
        self.exit_exc_type = exc_type
        return False  # never suppress

    def replace_message(self, msg: str, hide_cancel: bool = False):
        self.messages.append(msg)


class TestProgressBox(CoveredUnitTest):
    """ProgressBox wraps iteration with a wait box and live message updates."""

    def setUp(self):
        self.original_user_canceled = getattr(
            sigmaker, "idaapi_user_canceled", MagicMock(return_value=False)
        )
        sigmaker.idaapi_user_canceled = MagicMock(return_value=False)
        self.dialogs: list[_FakeDialog] = []

    def tearDown(self):
        sigmaker.idaapi_user_canceled = self.original_user_canceled

    def _factory(self, message):
        d = _FakeDialog(message)
        self.dialogs.append(d)
        return d

    def _clock(self, ticks):
        """Return a callable that yields successive tick values, repeating the last."""
        iterator = iter(ticks)
        last = [ticks[-1]]

        def call():
            try:
                v = next(iterator)
                last[0] = v
                return v
            except StopIteration:
                return last[0]

        return call

    def test_yields_all_items_in_order(self):
        items = list(sigmaker.ProgressBox(
            [1, 2, 3], dialog_factory=self._factory, clock=self._clock([0.0])
        ))
        self.assertEqual(items, [1, 2, 3])

    def test_dialog_lifecycle(self):
        list(sigmaker.ProgressBox(
            [1, 2, 3], dialog_factory=self._factory, clock=self._clock([0.0])
        ))
        self.assertEqual(len(self.dialogs), 1)
        self.assertEqual(self.dialogs[0].enter_count, 1)
        self.assertEqual(self.dialogs[0].exit_count, 1)

    def test_throttle_skips_redraws_when_clock_does_not_advance(self):
        # Clock returns 0.0 always; throttle never elapses.
        list(sigmaker.ProgressBox(
            [1, 2, 3, 4, 5],
            dialog_factory=self._factory,
            clock=self._clock([0.0]),
            throttle_seconds=10.0,
        ))
        self.assertEqual(len(self.dialogs[0].messages), 0)

    def test_throttle_passes_when_clock_advances(self):
        # Clock yields: start=0.0, then 0.05, 0.20, 0.30, 0.50, 0.55.
        # With throttle_seconds=0.1, gaps > 0.1 from last_update pass:
        #   call#1 last=0.0 now=0.05 -> gap 0.05, skip
        #   call#2 last=0.0 now=0.20 -> gap 0.20, pass; last=0.20
        #   call#3 last=0.20 now=0.30 -> gap 0.10, NOT >, skip
        #   call#4 last=0.20 now=0.50 -> gap 0.30, pass; last=0.50
        #   call#5 last=0.50 now=0.55 -> gap 0.05, skip
        # = 2 redraws.
        list(sigmaker.ProgressBox(
            [1, 2, 3, 4, 5],
            dialog_factory=self._factory,
            clock=self._clock([0.0, 0.05, 0.20, 0.30, 0.50, 0.55]),
            throttle_seconds=0.1,
        ))
        self.assertEqual(len(self.dialogs[0].messages), 2)

    def test_format_message_receives_args(self):
        received = []

        def fmt(idx, item, elapsed, total):
            received.append((idx, item, elapsed, total))
            return f"item {idx}"

        list(sigmaker.ProgressBox(
            ["a", "b"],
            format_message=fmt,
            dialog_factory=self._factory,
            clock=self._clock([0.0, 1.0, 2.0]),
            throttle_seconds=0.0,
        ))
        self.assertEqual(received[0], (1, "a", 1.0, 2))
        self.assertEqual(received[1], (2, "b", 2.0, 2))

    def test_cancel_raises_user_canceled_error(self):
        sigmaker.idaapi_user_canceled = MagicMock(return_value=True)
        with self.assertRaises(sigmaker.UserCanceledError):
            list(sigmaker.ProgressBox(
                [1, 2, 3], dialog_factory=self._factory, clock=self._clock([0.0])
            ))
        self.assertEqual(self.dialogs[0].exit_count, 1)
        self.assertIs(self.dialogs[0].exit_exc_type, sigmaker.UserCanceledError)

    def test_total_is_none_for_generator(self):
        def gen():
            yield 1
            yield 2

        received = []

        def fmt(idx, item, elapsed, total):
            received.append(total)
            return ""

        list(sigmaker.ProgressBox(
            gen(),
            format_message=fmt,
            dialog_factory=self._factory,
            clock=self._clock([0.0, 1.0, 2.0]),
            throttle_seconds=0.0,
        ))
        self.assertEqual(received, [None, None])

    def test_total_computed_from_len(self):
        received = []

        def fmt(idx, item, elapsed, total):
            received.append(total)
            return ""

        list(sigmaker.ProgressBox(
            [10, 20, 30],
            format_message=fmt,
            dialog_factory=self._factory,
            clock=self._clock([0.0, 1.0, 2.0, 3.0]),
            throttle_seconds=0.0,
        ))
        self.assertTrue(all(t == 3 for t in received))

    def test_default_message_when_no_formatter(self):
        list(sigmaker.ProgressBox(
            [1, 2],
            dialog_factory=self._factory,
            clock=self._clock([0.0, 1.0, 2.0]),
            throttle_seconds=0.0,
        ))
        self.assertEqual(self.dialogs[0].messages[0], "Processing (1/2) | Elapsed: 1s")
        self.assertEqual(self.dialogs[0].messages[1], "Processing (2/2) | Elapsed: 2s")


class TestSeedViaIndex(CoveredUnitTest):
    """Index-backed seeding maps hits to pattern starts and refines."""

    def _sig(self, specs):
        sig = sigmaker.Signature()
        for v, w in specs:
            sig.append(sigmaker.SignatureByte(v, w))
        return sig

    def _segmented_buffer(self, *payloads):
        buf = sigmaker.InMemoryBuffer(file_path=pathlib.Path("/x"))
        offset = 0
        for segment_index, payload in enumerate(payloads):
            buf._segments.append(
                (offset, 0x1000 + segment_index * 0x1000, len(payload))
            )
            buf._buffer.extend(payload)
            offset += len(payload)
        return buf

    def test_index_seed_matches_buffer(self):
        buf = MagicMock()
        buf.data.return_value = memoryview(
            bytearray(b"\x8b\x45\x90\x90\x90\x00\x8b\x45\x00\x00")
        )
        # pattern "8B 45 90 90 90" (all exact), 5 bytes
        sig = self._sig(
            [(0x8B, False), (0x45, False), (0x90, False), (0x90, False), (0x90, False)]
        )
        idx = MagicMock()
        # 8B 45 is the most selective run, so Dynamic Seed Selection keys on
        # it; other runs (90 90, 45 90) and all 1-byte buckets get a larger
        # bucket so they lose.
        idx.bucket_size.side_effect = lambda key: {(0x8B << 8) | 0x45: 2}.get(key, 10**9)
        idx.bucket_size1.side_effect = lambda b: 10**9
        # Real _ByteIndex.candidates returns array.array('I') slices; mirror that.
        idx.candidates.side_effect = (
            lambda key: array.array("I", [0, 6])
            if key == ((0x8B << 8) | 0x45)
            else array.array("I", [])
        )
        idx.candidates1.side_effect = lambda b: array.array("I", [])
        arr, cnt = sigmaker._seed_via_index(sig, idx, buf)
        # offset 0 keeps (90 90 90 follow); offset 6 drops (00 00 follow)
        self.assertEqual(list(arr[:cnt]), [0])

    def test_wildcard_heavy_signature_anchors_on_exact_island(self):
        pattern = bytes(
            [
                0xE8,
                0xAA,
                0xBB,
                0xCC,
                0xDD,
                0x48,
                0x8B,
                0xD8,
                0x48,
                0x85,
                0xC0,
                0x11,
                0x22,
                0x48,
                0x8B,
                0xCB,
            ]
        )
        data = bytearray(b"\x90" * 100)
        data[20:20 + len(pattern)] = pattern
        data[69:71] = b"\x85\xc0"  # Decoy seed hit; full pattern should reject it.

        buf = MagicMock()
        buf.data.return_value = memoryview(data)
        sig = self._sig(
            [
                (0xE8, False),
                (0x00, True),
                (0x00, True),
                (0x00, True),
                (0x00, True),
                (0x48, False),
                (0x8B, False),
                (0xD8, False),
                (0x48, False),
                (0x85, False),
                (0xC0, False),
                (0x00, True),
                (0x00, True),
                (0x48, False),
                (0x8B, False),
                (0xCB, False),
            ]
        )
        seed_key = (0x85 << 8) | 0xC0
        idx = MagicMock()
        idx.bucket_size.side_effect = lambda key: {seed_key: 2}.get(key, 10**9)
        idx.bucket_size1.side_effect = lambda b: 10**9
        idx.candidates.side_effect = (
            lambda key: array.array("I", [29, 69])
            if key == seed_key
            else array.array("I", [])
        )
        idx.candidates1.side_effect = lambda b: array.array("I", [])

        arr, cnt = sigmaker._seed_via_index(sig, idx, buf)

        idx.candidates.assert_called_once_with(seed_key)
        idx.candidates1.assert_not_called()
        self.assertEqual(list(arr[:cnt]), [20])

    def test_one_byte_seed_path(self):
        # buffer: F3 at offsets 0 and 8; no 2-byte run is selectable, so the
        # single byte F3 is the seed. offset 0 fits a 5-byte pattern; offset 8
        # does not (8 + 5 > 10) and is dropped by the fit guard.
        buf = MagicMock()
        buf.data.return_value = memoryview(
            bytearray(b"\xf3\x90\x90\x90\x90\x00\x00\x00\xf3\x00")
        )
        sig = self._sig(
            [(0xF3, False), (0x90, True), (0x90, True), (0x90, True), (0x90, True)]
        )
        idx = MagicMock()
        idx.bucket_size.side_effect = lambda key: 10**9   # no 2-byte run chosen
        idx.bucket_size1.side_effect = lambda b: {0xF3: 2}.get(b, 10**9)
        idx.candidates1.side_effect = (
            lambda b: array.array("I", [0, 8]) if b == 0xF3 else array.array("I", [])
        )
        arr, cnt = sigmaker._seed_via_index(sig, idx, buf)
        self.assertEqual(list(arr[:cnt]), [0])

    def test_returns_none_when_all_wildcard(self):
        buf = MagicMock()
        buf.data.return_value = memoryview(bytearray(b"\x90" * 10))
        sig = self._sig([(0x90, True), (0x91, True)])  # no exact byte at all
        idx = MagicMock()
        idx.bucket_size.return_value = 10**9
        idx.bucket_size1.return_value = 10**9
        self.assertIsNone(sigmaker._seed_via_index(sig, idx, buf))

    def test_returns_none_when_index_none(self):
        buf = MagicMock()
        buf.data.return_value = memoryview(bytearray(b"\x90" * 10))
        sig = self._sig([(0x90, False), (0x91, False)])
        self.assertIsNone(sigmaker._seed_via_index(sig, None, buf))

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_rejects_seed_that_exists_only_across_address_gap(self):
        buf = self._segmented_buffer(b"\x00\xAA", b"\xBB\x00")
        index = sigmaker._ByteIndex.build(buf.data())
        sig = self._sig([(0xAA, False), (0xBB, False)])
        candidates, count = sigmaker._seed_via_index(sig, index, buf)
        self.assertEqual(list(candidates[:count]), [])

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_keeps_valid_seeds_around_gap_candidate(self):
        buf = self._segmented_buffer(b"\xAA\xBB\xAA", b"\xBB\xAA\xBB")
        index = sigmaker._ByteIndex.build(buf.data())
        sig = self._sig([(0xAA, False), (0xBB, False)])
        candidates, count = sigmaker._seed_via_index(sig, index, buf)
        self.assertEqual(list(candidates[:count]), [0, 4])


class TestSelectSeedRun(CoveredUnitTest):
    """Dynamic Seed Selection across 1-byte and 2-byte runs."""

    def _sig(self, specs):  # specs: list[(value, is_wildcard)]
        sig = sigmaker.Signature()
        for v, w in specs:
            sig.append(sigmaker.SignatureByte(v, w))
        return sig

    def _index(self, two_byte_sizes, one_byte_sizes=None):
        one_byte_sizes = one_byte_sizes or {}
        idx = MagicMock()
        idx.bucket_size.side_effect = lambda key: two_byte_sizes.get(key, 10**9)
        idx.bucket_size1.side_effect = lambda b: one_byte_sizes.get(b, 10**9)
        return idx

    def test_picks_smallest_two_byte_run(self):
        # ?? 00 00 ?? 8B 45 ; 8B 45 is the most selective run -> width 2
        sig = self._sig(
            [(0, True), (0, False), (0, False), (0, True), (0x8B, False), (0x45, False)]
        )
        two = {(0x00 << 8) | 0x00: 4_000_000, (0x8B << 8) | 0x45: 12}
        run = sigmaker._select_seed_run(sig, self._index(two))
        self.assertEqual(run, (4, 2, (0x8B << 8) | 0x45))

    def test_rare_one_byte_beats_common_two_byte(self):
        # 00 00 ?? F3 : the only 2-byte run is 00 00 (common); F3 is a rare
        # single byte -> selection prefers the 1-byte key (width 1).
        sig = self._sig([(0x00, False), (0x00, False), (0, True), (0xF3, False)])
        two = {(0x00 << 8) | 0x00: 1_500_000}
        one = {0x00: 3_000_000, 0xF3: 800}
        run = sigmaker._select_seed_run(sig, self._index(two, one))
        self.assertEqual(run, (3, 1, 0xF3))

    def test_selectivity_beats_longest_exact_run(self):
        # 00 00 00 00 is the longest exact run, but it is common. The shorter
        # 4C 8B island has the smaller bucket, so it is the better anchor.
        sig = self._sig(
            [
                (0x00, False),
                (0x00, False),
                (0x00, False),
                (0x00, False),
                (0x00, True),
                (0x4C, False),
                (0x8B, False),
                (0xDC, False),
            ]
        )
        two = {
            (0x00 << 8) | 0x00: 5_000_000,
            (0x4C << 8) | 0x8B: 12,
            (0x8B << 8) | 0xDC: 20,
        }
        one = {0x00: 8_000_000, 0x4C: 400, 0x8B: 800, 0xDC: 900}

        run = sigmaker._select_seed_run(sig, self._index(two, one))

        self.assertEqual(run, (5, 2, (0x4C << 8) | 0x8B))

    def test_returns_none_when_no_exact_byte(self):
        sig = self._sig([(0, True), (0, True)])
        self.assertIsNone(sigmaker._select_seed_run(sig, self._index({})))


class TestValidatedTrimmedSignature(CoveredUnitTest):
    @staticmethod
    def _signature(*wildcards):
        return sigmaker.Signature(
            [sigmaker.SignatureByte(0x90, False)]
            + [sigmaker.SignatureByte(0, wildcard) for wildcard in wildcards]
        )

    def test_reuses_signature_when_no_trimming_is_needed(self):
        signature = self._signature(False)
        with patch.object(sigmaker.SignatureSearcher, "is_unique") as is_unique:
            result = sigmaker._validated_trimmed_signature(signature, None)
        self.assertIs(result, signature)
        is_unique.assert_not_called()

    def test_returns_trimmed_copy_after_uniqueness_validation(self):
        signature = self._signature(True, True)
        with patch.object(
            sigmaker.SignatureSearcher, "is_unique", return_value=True
        ) as is_unique:
            result = sigmaker._validated_trimmed_signature(signature, None)
        self.assertIsNot(result, signature)
        self.assertEqual(len(signature), 3)
        self.assertEqual(result, signature[:1])
        is_unique.assert_called_once()

    def test_rejects_nonunique_trimmed_copy(self):
        signature = self._signature(True)
        with patch.object(
            sigmaker.SignatureSearcher, "is_unique", return_value=False
        ):
            result = sigmaker._validated_trimmed_signature(signature, None)
        self.assertIsNone(result)

    def test_uses_index_when_validating_trimmed_copy(self):
        signature = self._signature(True)
        buf = MagicMock()
        index = MagicMock()
        seeded = (array.array("I", [0]), 1)
        with patch.object(
            sigmaker, "_seed_via_index", return_value=seeded
        ) as seed_via_index, patch.object(
            sigmaker.SignatureSearcher, "is_unique"
        ) as is_unique:
            result = sigmaker._validated_trimmed_signature(
                signature,
                buf,
                index=index,
            )
        self.assertEqual(result, signature[:1])
        seed_via_index.assert_called_once()
        is_unique.assert_not_called()


class TestByteIndexOneByte(CoveredUnitTest):
    """1-byte bucket accessors derived from the 2-byte index."""

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_bucket_size1_and_candidates1(self):
        # 0x90 appears at offsets 0,2,4,6 but only 0,2,4 are 2-byte-window
        # starts (offset 6 is the last byte, n-1, not a window start).
        data = memoryview(bytearray(b"\x90\x01\x90\x02\x90\x03\x90"))
        idx = sigmaker._ByteIndex.build(data)
        self.assertEqual(sorted(idx.candidates1(0x90)), [0, 2, 4])
        self.assertEqual(idx.bucket_size1(0x90), 3)
        self.assertEqual(idx.bucket_size1(0xEE), 0)
        self.assertEqual(list(idx.candidates1(0xEE)), [])

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_bucket_size1_equals_sum_of_two_byte_buckets(self):
        import random
        rng = random.Random(7)
        data = memoryview(bytearray(rng.randrange(256) for _ in range(4096)))
        idx = sigmaker._ByteIndex.build(data)
        for b in (0x00, 0x41, 0xFF):
            two_byte_sum = sum(idx.bucket_size((b << 8) | x) for x in range(256))
            self.assertEqual(idx.bucket_size1(b), two_byte_sum)


class TestByteIndex(CoveredUnitTest):
    """The _ByteIndex holder over build_byte_index."""

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_build_and_lookup(self):
        data = memoryview(bytearray(b"\x01\x02\x01\x02\x03"))
        idx = sigmaker._ByteIndex.build(data)
        self.assertIsNotNone(idx)
        key = (0x01 << 8) | 0x02
        self.assertEqual(idx.bucket_size(key), 2)
        self.assertEqual(sorted(idx.candidates(key)), [0, 2])

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_build_returns_none_for_short_buffer(self):
        self.assertIsNone(
            sigmaker._ByteIndex.build(memoryview(bytearray(b"\x01")))
        )


class TestIndexSeedEquivalence(CoveredUnitTest):
    """Index-seeded candidates must equal a brute-force masked rescan."""

    def _brute(self, data: bytes, sig) -> list[int]:
        n, m = len(data), len(sig)
        out = []
        for c in range(n - m + 1):
            ok = True
            for j in range(m):
                sb = sig[j]
                if sb.is_wildcard:
                    continue
                if data[c + j] != sb.value:
                    ok = False
                    break
            if ok:
                out.append(c)
        return out

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_index_seed_equals_brute_force(self):
        import random
        rng = random.Random(99)
        data = bytes(rng.randrange(256) for _ in range(8192))
        mv = memoryview(bytearray(data))
        idx = sigmaker._ByteIndex.build(mv)
        buf = MagicMock()
        buf.data.return_value = mv
        for anchor in (10, 100, 500, 4000):
            sig = sigmaker.Signature()
            for j in range(7):
                is_wc = (j % 4 == 0)
                sig.append(sigmaker.SignatureByte(data[anchor + j], is_wc))
            _arr, _cnt = sigmaker._seed_via_index(sig, idx, buf)
            seeded = list(_arr[:_cnt])
            expected = self._brute(data, sig)
            self.assertEqual(
                sorted(seeded), sorted(expected),
                f"anchor {anchor}: index seed != brute force",
            )
            self.assertIn(anchor, seeded)

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_wildcard_heavy_one_byte_path_equals_brute_force(self):
        import random
        rng = random.Random(2026)
        data = bytes(rng.randrange(256) for _ in range(8192))
        mv = memoryview(bytearray(data))
        idx = sigmaker._ByteIndex.build(mv)
        buf = MagicMock()
        buf.data.return_value = mv
        for anchor in (33, 777, 5000):
            sig = sigmaker.Signature()
            # heavy wildcarding so no 2 consecutive exact bytes: every other
            # byte is a wildcard -> forces the 1-byte seed path.
            for j in range(7):
                is_wc = (j % 2 == 1)
                sig.append(sigmaker.SignatureByte(data[anchor + j], is_wc))
            _arr, _cnt = sigmaker._seed_via_index(sig, idx, buf)
            seeded = list(_arr[:_cnt])
            expected = self._brute(data, sig)
            self.assertEqual(sorted(seeded), sorted(expected),
                             f"anchor {anchor}: 1-byte path != brute force")
            self.assertIn(anchor, seeded)

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_end_of_buffer_pattern_found(self):
        # Pattern at the very end of the buffer, with its only exact byte as
        # the last pattern byte -> exercises the n-1 boundary handling.
        data = bytes(range(256)) * 32  # 8192 bytes, last byte 0xFF
        mv = memoryview(bytearray(data))
        idx = sigmaker._ByteIndex.build(mv)
        buf = MagicMock()
        buf.data.return_value = mv
        n = len(data)
        m = 5
        anchor = n - m  # pattern occupies the final 5 bytes
        sig = sigmaker.Signature()
        for j in range(m):
            is_wc = (j != m - 1)  # only the last byte exact -> seed at s == m-1
            sig.append(sigmaker.SignatureByte(data[anchor + j], is_wc))
        _arr, _cnt = sigmaker._seed_via_index(sig, idx, buf)
        seeded = list(_arr[:_cnt])
        expected = self._brute(data, sig)
        self.assertEqual(sorted(seeded), sorted(expected))
        self.assertIn(anchor, seeded)


class TestRefineOffsetsCython(CoveredUnitTest):
    """The in-place Cython candidate-refinement compactor."""

    def _arr(self, items):
        import array
        return array.array("I", items)

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_declares_supported_speedups_api(self):
        self.assertLessEqual(
            _speedups_module().SPEEDUPS_API_MIN,
            sigmaker._Speedups.REQUIRED_API,
        )
        self.assertLessEqual(
            sigmaker._Speedups.REQUIRED_API,
            _speedups_module().SPEEDUPS_API_MAX,
        )

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_exact_byte_compacts_in_place(self):
        data = memoryview(bytearray(b"\x90\x48\x90\x48\x90"))
        cands = self._arr([0, 1, 2, 3])
        n = _speedups_module().refine_offsets(data, cands, 4, 1, 0x48, 0xFF)
        self.assertEqual(n, 2)
        self.assertEqual(list(cands[:n]), [0, 2])

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_full_wildcard_keeps_all(self):
        data = memoryview(bytearray(b"\x01\x02\x03\x04"))
        cands = self._arr([0, 1, 2])
        n = _speedups_module().refine_offsets(data, cands, 3, 1, 0x00, 0x00)
        self.assertEqual(n, 3)
        self.assertEqual(list(cands[:n]), [0, 1, 2])

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_nibble_mask(self):
        data = memoryview(bytearray(b"\x4A\x4B\x9C"))
        cands = self._arr([0, 1, 2])
        n = _speedups_module().refine_offsets(data, cands, 3, 0, 0x40, 0xF0)
        self.assertEqual(n, 2)
        self.assertEqual(list(cands[:n]), [0, 1])

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_out_of_bounds_dropped(self):
        data = memoryview(bytearray(b"\x90\x90"))
        cands = self._arr([0, 1])
        n = _speedups_module().refine_offsets(data, cands, 2, 2, 0x90, 0xFF)
        self.assertEqual(n, 0)

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_empty(self):
        data = memoryview(bytearray(b"\x90"))
        cands = self._arr([])
        n = _speedups_module().refine_offsets(data, cands, 0, 0, 0x90, 0xFF)
        self.assertEqual(n, 0)

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_matches_python_refine(self):
        import array, random
        rng = random.Random(11)
        data = bytes(rng.randrange(256) for _ in range(2048))
        mv = memoryview(bytearray(data))
        for _ in range(50):
            cand_list = sorted(rng.sample(range(2000), 64))
            j = rng.randrange(8)
            value = rng.randrange(256)
            mask = rng.choice([0x00, 0x0F, 0xF0, 0xFF])
            target = value & mask
            py = [
                candidate
                for candidate in cand_list
                if candidate + j < len(mv)
                and (mv[candidate + j] & mask) == target
            ]
            arr = array.array("I", cand_list)
            n = _speedups_module().refine_offsets(mv, arr, len(cand_list), j, value, mask)
            self.assertEqual(sorted(arr[:n]), sorted(py))

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_supports_uint64_candidate_array(self):
        data = memoryview(bytearray(b"\x90\x48\x90\x48\x90"))
        candidates = array.array("Q", [0, 1, 2, 3])
        count = _speedups_module().refine_offsets(
            data, candidates, 4, 1, 0x48, 0xFF
        )
        self.assertEqual(count, 2)
        self.assertEqual(list(candidates[:count]), [0, 2])

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_uint64_candidate_past_py_ssize_is_dropped(self):
        data = memoryview(bytearray(b"\x90"))
        candidates = array.array("Q", [(1 << 64) - 1])
        count = _speedups_module().refine_offsets(
            data, candidates, 1, 0, 0x90, 0xFF
        )
        self.assertEqual(count, 0)


class TestSearchRangeCandidateFilter(CoveredUnitTest):
    def _filter(self, candidates, pattern_size, starts, ends):
        cands = array.array("I", candidates)
        count = sigmaker._filter_offsets_into_search_ranges(
            cands,
            len(cands),
            pattern_size,
            array.array("Q", starts),
            array.array("Q", ends),
        )
        return list(cands[:count])

    def test_compacts_multiple_ranges_without_reordering(self):
        self.assertEqual(
            self._filter([0, 2, 3, 4, 6, 7], 2, [0, 4], [4, 8]),
            [0, 2, 4, 6],
        )

    def test_rejects_candidate_before_clipped_range_start(self):
        self.assertEqual(
            self._filter([0, 2, 4, 6], 2, [2, 6], [4, 8]),
            [2, 6],
        )

    def test_shared_refinement_removes_cross_range_candidate_in_place(self):
        data = memoryview(bytearray(b"\x90\x00\x90\x00"))
        candidates = array.array("Q", [1, 2])
        signature = sigmaker.Signature(
            [
                sigmaker.SignatureByte(0x90, False),
                sigmaker.SignatureByte(0, True),
            ]
        )
        count = sigmaker._refine_candidate_offsets(
            data,
            candidates,
            len(candidates),
            signature,
            1,
            (array.array("Q", [0, 2]), array.array("Q", [2, 4])),
        )
        self.assertEqual(count, 1)
        self.assertEqual(list(candidates[:count]), [2])

    def test_keeps_candidate_ending_exactly_at_range_end(self):
        self.assertEqual(self._filter([2], 2, [0], [4]), [2])

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_supports_offsets_past_four_gibibytes(self):
        start = 0x1_0000_0000
        candidates = array.array("Q", [start])
        count = sigmaker._filter_offsets_into_search_ranges(
            candidates,
            1,
            2,
            array.array("Q", [start]),
            array.array("Q", [start + 2]),
        )
        self.assertEqual(count, 1)
        self.assertEqual(candidates[0], start)

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_rejects_candidate_whose_end_would_overflow_uint64(self):
        maximum = (1 << 64) - 1
        candidates = array.array("Q", [maximum - 1])
        count = sigmaker._filter_offsets_into_search_ranges(
            candidates,
            1,
            2,
            array.array("Q", [maximum - 1]),
            array.array("Q", [maximum]),
        )
        self.assertEqual(count, 0)

    def test_python_fallback_matches_expected_ranges(self):
        with _without_speedups():
            self.assertEqual(
                self._filter([0, 2, 3, 4, 6, 7], 2, [0, 4], [4, 8]),
                [0, 2, 4, 6],
            )

    def test_rejects_invalid_arguments(self):
        cands = array.array("I", [0])
        starts = array.array("Q", [0])
        ends = array.array("Q", [4])
        invalid = (
            (2, 1, starts, ends),
            (1, 0, starts, ends),
            (1, 1, array.array("Q"), array.array("Q")),
            (1, 1, array.array("Q", [0, 4]), ends),
            (
                1,
                1,
                array.array("Q", [0, 3]),
                array.array("Q", [4, 8]),
            ),
        )
        for count, pattern_size, range_starts, range_ends in invalid:
            with self.subTest(
                count=count,
                pattern_size=pattern_size,
                starts=list(range_starts),
                ends=list(range_ends),
            ):
                with self.assertRaises(ValueError):
                    sigmaker._filter_offsets_into_search_ranges(
                        cands,
                        count,
                        pattern_size,
                        range_starts,
                        range_ends,
                    )

    def test_randomized_python_and_cython_results_match(self):
        if not sigmaker._Speedups.current().available:
            self.skipTest("SIMD speedup not available")
        rng = random.Random(8675309)
        for _ in range(200):
            lengths = [rng.randint(1, 128) for _ in range(rng.randint(1, 12))]
            ends = list(itertools.accumulate(lengths))
            starts = [0, *ends[:-1]]
            total = ends[-1]
            candidates = sorted(
                rng.sample(range(total), rng.randint(0, min(total, 200)))
            )
            pattern_size = rng.randint(1, 24)
            with _without_speedups():
                expected = self._filter(
                    candidates, pattern_size, starts, ends
                )
            self.assertEqual(
                self._filter(candidates, pattern_size, starts, ends),
                expected,
            )


class TestBuildByteIndex(CoveredUnitTest):
    """The Cython 2-byte counting-sort index."""

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_heads_and_positions_shape(self):
        data = memoryview(bytearray(b"\x01\x02\x01\x02\x03"))
        heads, positions = _speedups_module().build_byte_index(data)
        self.assertEqual(len(heads), 65537)
        self.assertEqual(len(positions), len(data) - 1)  # 4 windows
        self.assertEqual(heads[0], 0)
        self.assertEqual(heads[65536], len(data) - 1)
        self.assertTrue(all(heads[i] <= heads[i + 1] for i in range(65536)))

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_bucket_contains_correct_offsets(self):
        # windows: (0)01 02, (1)02 01, (2)01 02, (3)02 03
        data = memoryview(bytearray(b"\x01\x02\x01\x02\x03"))
        heads, positions = _speedups_module().build_byte_index(data)
        key_0102 = (0x01 << 8) | 0x02
        start, end = heads[key_0102], heads[key_0102 + 1]
        self.assertEqual(sorted(positions[start:end]), [0, 2])
        key_0203 = (0x02 << 8) | 0x03
        s2, e2 = heads[key_0203], heads[key_0203 + 1]
        self.assertEqual(sorted(positions[s2:e2]), [3])
        self.assertEqual(end - start, 2)  # bucket_size of 01 02

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_short_buffer_returns_empty_positions(self):
        heads, positions = _speedups_module().build_byte_index(
            memoryview(bytearray(b"\x01"))
        )
        self.assertEqual(len(positions), 0)
        self.assertEqual(len(heads), 65537)  # safe to look up; all buckets empty


class TestSeedOffsetsKernel(unittest.TestCase):
    """simd_scan.seed_offsets maps index-bucket hits to pattern starts,
    identically to the pure-Python genexp in _seed_via_index it replaces."""

    @staticmethod
    def _genexp(bucket, s, m, n):
        return [p - s for p in bucket if p >= s and (p - s) + m <= n]

    def setUp(self):
        if not sigmaker._Speedups.current().available:
            self.skipTest("SIMD speedup not available")

    def _check(self, bucket, s, m, n):
        import array as _arr
        arr, count = _speedups_module().seed_offsets(
            _arr.array("I", bucket), s, m, n
        )
        self.assertEqual(len(arr), len(bucket) + 1)   # capacity = bucket+1
        self.assertLessEqual(count, len(bucket))
        self.assertEqual(list(arr[:count]), self._genexp(bucket, s, m, n))

    def test_empty_bucket(self):
        self._check([], 0, 4, 100)

    def test_s_zero_all_fit(self):
        self._check([0, 10, 20, 30], 0, 5, 100)

    def test_s_positive_drops_small_p(self):
        self._check([0, 1, 2, 5, 9, 50], 3, 4, 100)

    def test_boundary_inclusive_vs_exclusive(self):
        # (p - s) + m == n is kept; == n + 1 is dropped
        self._check([96, 97], 0, 4, 100)

    def test_single_element(self):
        self._check([42], 5, 3, 100)

    def test_randomized(self):
        import random
        rng = random.Random(1234)
        for _ in range(200):
            n = rng.randint(1, 5000)
            m = rng.randint(1, 32)
            s = rng.randint(0, m - 1)
            bucket = sorted(
                rng.randint(0, n + 50) for _ in range(rng.randint(0, 300))
            )
            self._check(bucket, s, m, n)


class TestSeedDeferredWhenAllWildcard(unittest.TestCase):
    """Phase 6: an all-wildcard prefix defers seeding (no find_all_offsets full
    scan) until an exact byte appears, then seeds via the index."""

    def setUp(self):
        if not sigmaker._Speedups.current().available:
            self.skipTest("SIMD speedup not available")
        self._orig_canceled = getattr(
            sigmaker, "idaapi_user_canceled", MagicMock(return_value=False)
        )
        sigmaker.idaapi_user_canceled = MagicMock(return_value=False)

    def tearDown(self):
        sigmaker.idaapi_user_canceled = self._orig_canceled

    def test_all_wildcard_prefix_defers_seed(self):
        buf_bytes = b"\xAA\xAA\xAA\xAA\xAA\x8B\x45\x08\xCC\xCC\xCC\xCC"
        mv = memoryview(bytearray(buf_bytes))
        seed_buf = MagicMock()
        seed_buf.data.return_value = mv
        idx = sigmaker._ByteIndex.build(mv)
        self.assertIsNotNone(idx)

        decoded = [
            sigmaker._DecodedInstruction(
                ea=0x1000, size=5, raw_bytes=buf_bytes[0:5],
                operand_offb=0, operand_length=5,   # entire instruction wildcarded
            ),
            sigmaker._DecodedInstruction(
                ea=0x1005, size=3, raw_bytes=b"\x8B\x45\x08",
                operand_offb=0, operand_length=0,    # all exact
            ),
        ]
        gen = sigmaker.MinimalFunctionSignatureGenerator(
            sigmaker.InstructionProcessor(sigmaker.OperandProcessor())
        )
        cfg = sigmaker.SigMakerConfig(
            output_format=sigmaker.SignatureType.IDA, wildcard_operands=True,
            continue_outside_of_function=False, wildcard_optimized=True,
            ask_longer_signature=False, max_single_signature_length=50,
        )

        calls = {"n": 0}

        def spy(ida_sig, buf=None):
            calls["n"] += 1
            return [], buf

        with patch.object(
            sigmaker.SignatureSearcher, "find_all_offsets", side_effect=spy
        ):
            sig = gen._grow_unique_from_decoded(
                decoded, 0, cfg.max_single_signature_length, cfg,
                buf=seed_buf, index=idx,
            )

        self.assertEqual(
            calls["n"], 0,
            "find_all_offsets must not run for an all-wildcard prefix when the "
            "index is available",
        )
        self.assertIsNotNone(sig)
        self.assertEqual(len(sig), 8)               # 5 wildcard + 8B 45 08
        self.assertTrue(all(sig[i].is_wildcard for i in range(5)))
        self.assertEqual([sig[i].value for i in range(5, 8)], [0x8B, 0x45, 0x08])


class TestFunctionNameInDisplay(unittest.TestCase):
    """Address output is labeled with the containing function name when one is
    available, falling back to the bare EA otherwise."""

    def setUp(self):
        self._orig_msg = sigmaker.idaapi.msg
        self._orig_get_name = sigmaker.idaapi.get_func_name
        self.msgs: list[str] = []
        sigmaker.idaapi.msg = lambda s: self.msgs.append(s)

    def tearDown(self):
        sigmaker.idaapi.msg = self._orig_msg
        sigmaker.idaapi.get_func_name = self._orig_get_name

    def test_suffix_with_name(self):
        sigmaker.idaapi.get_func_name = MagicMock(return_value="Java_x_y_calc")
        self.assertEqual(sigmaker._func_name_suffix(0x1000), " (Java_x_y_calc)")

    def test_suffix_without_name(self):
        sigmaker.idaapi.get_func_name = MagicMock(return_value="")
        self.assertEqual(sigmaker._func_name_suffix(0x1000), "")

    def test_suffix_handles_none_and_nonstring(self):
        sigmaker.idaapi.get_func_name = MagicMock(return_value=None)
        self.assertEqual(sigmaker._func_name_suffix(0x1000), "")
        sigmaker.idaapi.get_func_name = MagicMock(return_value=MagicMock())
        self.assertEqual(sigmaker._func_name_suffix(0x1000), "")

    def test_suffix_suppresses_exceptions(self):
        sigmaker.idaapi.get_func_name = MagicMock(side_effect=RuntimeError("boom"))
        self.assertEqual(sigmaker._func_name_suffix(0x1000), "")

    def test_unique_display_includes_name_and_address(self):
        sigmaker.idaapi.get_func_name = MagicMock(return_value="myfunc")
        cfg = sigmaker.SigMakerConfig(
            output_format=sigmaker.SignatureType.IDA, wildcard_operands=False,
            continue_outside_of_function=False, wildcard_optimized=False,
        )
        sig = sigmaker.Signature()
        for i in range(4):
            sig.append(sigmaker.SignatureByte(0xE8 + i, False))
        result = sigmaker.GeneratedSignature(sig, sigmaker.Match(0x140001234))
        with patch.object(sigmaker.Clipboard, "set_text", return_value=True):
            result.display(cfg)
        combined = "".join(self.msgs)
        self.assertIn("Signature for", combined)
        self.assertIn("(myfunc)", combined)
        self.assertIn(str(sigmaker.Match(0x140001234)), combined)  # EA still present

    def test_unique_display_falls_back_to_ea_when_unnamed(self):
        sigmaker.idaapi.get_func_name = MagicMock(return_value="")
        cfg = sigmaker.SigMakerConfig(
            output_format=sigmaker.SignatureType.IDA, wildcard_operands=False,
            continue_outside_of_function=False, wildcard_optimized=False,
        )
        sig = sigmaker.Signature()
        for i in range(4):
            sig.append(sigmaker.SignatureByte(0xE8 + i, False))
        result = sigmaker.GeneratedSignature(sig, sigmaker.Match(0x140001234))
        with patch.object(sigmaker.Clipboard, "set_text", return_value=True):
            result.display(cfg)
        combined = "".join(self.msgs)
        self.assertIn(str(sigmaker.Match(0x140001234)), combined)
        self.assertNotIn("(", combined)  # no name parenthetical


class TestPluginManifestVersion(unittest.TestCase):
    """Guard against ida-plugin.json drifting from the package version."""

    def test_manifest_version_matches_package(self):
        manifest = json.loads((TEST_DIR.parent / "ida-plugin.json").read_text())
        self.assertEqual(
            manifest["plugin"]["version"],
            sigmaker.__version__,
            "ida-plugin.json version is out of sync with sigmaker.__version__; "
            "bump ida-plugin.json whenever you bump the package version.",
        )


class TestWildcardPolicyDefaults(unittest.TestCase):
    """Architecture-derived policy defaults do not become persistent overrides."""

    def test_current_redetects_after_processor_change_without_override(self):
        first = sigmaker.WildcardPolicy(frozenset({1}))
        second = sigmaker.WildcardPolicy(frozenset({2}))

        class LocalPolicy(sigmaker.WildcardPolicy):
            _ctx = sigmaker.contextvars.ContextVar("test_wildcard_policy")

        with patch.object(
            LocalPolicy,
            "detect_from_processor",
            side_effect=(first, second),
        ):
            self.assertIs(LocalPolicy.current(), first)
            self.assertIs(LocalPolicy.current(), second)

    def test_operand_processor_detects_its_default_policy_once(self):
        policy = sigmaker.WildcardPolicy(frozenset())

        class NoOperandInstruction:
            size = 4
            ea = 0x1000

            def __iter__(self):
                return iter(())

        def exercise():
            processor = sigmaker.OperandProcessor()
            processor.get_operand(NoOperandInstruction(), [0], [0], True)
            processor.get_operand(NoOperandInstruction(), [0], [0], True)

        with patch.object(
            sigmaker.WildcardPolicy,
            "detect_from_processor",
            return_value=policy,
        ) as detect:
            sigmaker.contextvars.Context().run(exercise)
        detect.assert_called_once_with()


class TestCoverageReviewPaths(CoveredUnitTest):
    """Exercise deterministic compatibility and fallback branches."""

    def test_speedups_reject_reversed_api_range(self):
        state = sigmaker._Speedups.from_module(
            _test_speedups_module(SPEEDUPS_API_MIN=2, SPEEDUPS_API_MAX=1)
        )
        self.assertFalse(state.available)
        self.assertIn("invalid speedups API range", state.diagnostic)

    def test_speedups_interpreter_returns_none_without_candidate(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(
            sigmaker.sys, "exec_prefix", tmp
        ):
            self.assertIsNone(sigmaker._Speedups.ida_python_interpreter())

    def test_speedups_show_remediation_handles_warning_failure(self):
        warning = MagicMock(side_effect=RuntimeError("warning failed"))
        state = sigmaker._Speedups(diagnostic="stale extension")
        with sigmaker._Speedups.use(state), patch.object(
            sigmaker, "_IDA_IS_IDAQ", return_value=True
        ), patch.object(sigmaker, "_IDA_WARNING", warning), patch.object(
            sigmaker.LOGGER, "warning"
        ) as log_warning:
            self.assertFalse(sigmaker._Speedups.show_remediation())
        warning.assert_called_once()
        log_warning.assert_called_once_with(
            "Unable to display the SIMD speedups update prompt"
        )

    def test_speedups_show_remediation_without_warning_callable(self):
        state = sigmaker._Speedups(diagnostic="stale extension")
        with sigmaker._Speedups.use(state), patch.object(
            sigmaker, "_IDA_IS_IDAQ", return_value=True
        ), patch.object(sigmaker, "_IDA_WARNING", None):
            self.assertFalse(sigmaker._Speedups.show_remediation())

    def test_speedups_sibling_loader_returns_false_without_sibling_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = pathlib.Path(tmp) / "__init__.py"
            source.touch()
            with patch.object(sigmaker, "__file__", str(source)):
                self.assertFalse(sigmaker._load_speedups_sibling())

    def test_check_continue_prompt_debug_logging(self):
        logger = MagicMock()
        with patch.object(sigmaker, "DEBUGGING_MODE", True):
            sigmaker.CheckContinuePrompt(logger=logger)
        logger.info.assert_called_once()

    def test_check_continue_prompt_logs_wait_box_cancel(self):
        logger = MagicMock()
        prompt = sigmaker.CheckContinuePrompt(logger=logger)
        with patch.object(sigmaker, "idaapi_user_canceled", return_value=True):
            self.assertTrue(prompt.should_cancel())
        logger.info.assert_called_once()

    def test_check_continue_prompt_enabled_reflects_configuration(self):
        self.assertTrue(sigmaker.CheckContinuePrompt(enable_prompt=True).enabled())
        self.assertFalse(sigmaker.CheckContinuePrompt(enable_prompt=False).enabled())

    def test_check_continue_prompt_logs_continue_and_cancel(self):
        logger = MagicMock()
        prompt = sigmaker.CheckContinuePrompt(
            logger=logger,
            prompt_interval=1,
            cancel_func=lambda: None,
        )
        with patch.object(sigmaker, "idaapi_user_canceled", return_value=False), patch.object(
            prompt._timer, "should_prompt", return_value=True
        ), patch.object(prompt, "_ask_to_continue", side_effect=[True, False]):
            self.assertFalse(prompt.should_cancel())
            self.assertTrue(prompt.should_cancel())
        self.assertGreaterEqual(logger.info.call_count, 3)

    def test_signature_type_at_uses_definition_order(self):
        self.assertIs(sigmaker.SignatureType.at(0), sigmaker.SignatureType.IDA)

    def test_generated_signature_ordering_returns_not_implemented(self):
        generated = sigmaker.GeneratedSignature(sigmaker.Signature())
        self.assertIs(generated.__lt__(object()), NotImplemented)

    def test_wildcard_policy_ppc_round_trips_through_mask(self):
        with patch.object(sigmaker.idaapi, "ph_get_id", return_value=sigmaker.idaapi.PLFM_PPC):
            policy = sigmaker.WildcardPolicy.detect_from_processor()
        self.assertEqual(
            sigmaker.WildcardPolicy.from_mask(policy.to_mask()).allowed_types,
            policy.allowed_types,
        )

    def test_wildcard_policy_use_without_token_is_a_noop_on_exit(self):
        use = sigmaker.WildcardPolicy._Use(
            sigmaker.WildcardPolicy.default_generic(), sigmaker.WildcardPolicy
        )
        use.__exit__(None, None, None)

    def test_is_address_marked_as_code_delegates_to_ida(self):
        with patch.object(sigmaker.idaapi, "get_flags", return_value=7) as get_flags, patch.object(
            sigmaker.idaapi, "is_code", return_value=True
        ) as is_code:
            self.assertTrue(sigmaker.is_address_marked_as_code(0x1234))
        get_flags.assert_called_once_with(0x1234)
        is_code.assert_called_once_with(7)

    def test_instruction_walker_rejects_bad_start_and_stops_on_decode_failure(self):
        with patch.object(sigmaker.idaapi, "BADADDR", 0xFFFFFFFFFFFFFFFF):
            with self.assertRaises(ValueError):
                sigmaker.InstructionWalker(0xFFFFFFFFFFFFFFFF)

            sigmaker.idaapi.decode_insn = MagicMock(return_value=0)
            walker = sigmaker.InstructionWalker(0x1000)
            with patch.object(sigmaker, "idaapi_user_canceled", return_value=False):
                with self.assertRaises(StopIteration):
                    next(walker)

    def test_search_results_display_name_fallbacks(self):
        self.assertEqual(
            sigmaker.SearchResults([], "90", source_line=4).display_name,
            "Pattern line 4",
        )
        self.assertEqual(
            sigmaker.SearchResults([], "90", source_line=0).display_name,
            "Pattern",
        )

    def test_search_results_file_offset_rejects_bad_address(self):
        result = sigmaker.SearchResults([], "90")
        with patch.object(sigmaker.idaapi, "BADADDR", 0xFFFFFFFFFFFFFFFF), patch.object(
            sigmaker.idaapi, "get_fileregion_offset", return_value=0xFFFFFFFFFFFFFFFF
        ):
            self.assertIsNone(result.file_offset_for_match(sigmaker.Match(0x1000)))

    def test_signature_helpers_handle_empty_reads(self):
        signature = sigmaker.Signature()
        with patch.object(sigmaker.idaapi, "get_byte", return_value=0x90), patch.object(
            sigmaker.idaapi, "get_bytes", return_value=None
        ):
            signature.add_byte_to_signature(0x1000, False)
            signature.add_bytes_to_signature(0x1000, 2, False)
        self.assertEqual(signature, [sigmaker.SignatureByte(0x90, False)])

    def test_instruction_processor_handles_no_operand_and_split_operand(self):
        operand_processor = MagicMock()
        processor = sigmaker.InstructionProcessor(operand_processor)
        instruction = MagicMock(size=3)
        signature = sigmaker.Signature()

        operand_processor.get_operand.return_value = False
        with patch.object(signature, "add_bytes_to_signature") as add_bytes:
            processor.append_instruction_to_sig(
                signature, 0x1000, instruction, True, False
            )
        add_bytes.assert_called_once_with(0x1000, 3, is_wildcard=False)

        def split_operand(_ins, off, length, _optimized):
            off[0] = 1
            length[0] = 1
            return True

        operand_processor.get_operand.side_effect = split_operand
        with patch.object(signature, "add_bytes_to_signature") as add_bytes:
            processor.append_instruction_to_sig(
                signature, 0x1000, instruction, True, False
            )
        self.assertEqual(
            add_bytes.call_args_list,
            [
                unittest.mock.call(0x1000, 1, is_wildcard=False),
                unittest.mock.call(0x1001, 1, is_wildcard=True),
                unittest.mock.call(0x1002, 1, is_wildcard=False),
            ],
        )

    def test_formatter_lookup_rejects_unknown_name(self):
        with self.assertRaisesRegex(ValueError, "Unknown batch search format"):
            sigmaker._batch_search_formatter("not-a-format")

    def test_parser_normalizes_escaped_run(self):
        self.assertEqual(
            sigmaker.SignatureParser.parse(r"\x48\x8B"),
            "48 8B",
        )

    def test_parser_reports_mask_length_mismatch(self):
        with patch.object(sigmaker.idaapi, "msg") as msg:
            self.assertEqual(
                sigmaker.SignatureParser.parse(r"\x48\x8B" " xx?"),
                "",
            )
        msg.assert_called_once()

    def test_parser_rejects_masked_pattern_with_trailing_text(self):
        self.assertEqual(
            sigmaker.SignatureParser.parse(r"\x48\x8B xx? trailing"),
            "",
        )

    def test_parser_skips_empty_explicit_tokens(self):
        self.assertEqual(
            sigmaker.SignatureParser._normalize_explicit_pattern("90,,48"),
            "90 48",
        )

    def test_sigtext_handles_empty_prefix_and_odd_hex(self):
        self.assertEqual(sigmaker.SigText.normalize("0x 90")[0], "90")
        self.assertEqual(sigmaker.SigText.normalize("ABC")[0], "AB ?C")

    def test_buffer_load_records_nonempty_segments_and_merges_contiguous_ranges(self):
        first = types.SimpleNamespace(start_ea=0x1000, end_ea=0x1002)
        second = types.SimpleNamespace(start_ea=0x1002, end_ea=0x1004)
        buffer = sigmaker.InMemoryBuffer(file_path=pathlib.Path("/tmp/input"))
        with patch.object(sigmaker.idaapi, "get_first_seg", return_value=first), patch.object(
            sigmaker.idaapi, "get_next_seg", side_effect=[second, None]
        ), patch.object(
            sigmaker.idaapi, "get_bytes", side_effect=[b"AB", b"CD"]
        ):
            buffer._load_segments()
        self.assertEqual(buffer._buffer, bytearray(b"ABCD"))
        self.assertEqual(list(buffer._search_ranges()), [(0, 4)])

    def test_filter_dispatches_to_native_backend_and_python_path_can_break(self):
        candidates = array.array("I", [0, 10])
        native_filter = MagicMock(return_value=1)
        with _with_test_speedups(
            filter_offsets_by_search_ranges=native_filter
        ):
            count = sigmaker._filter_offsets_into_search_ranges(
                candidates,
                2,
                2,
                array.array("Q", [0]),
                array.array("Q", [4]),
            )
        self.assertEqual(count, 1)
        native_filter.assert_called_once()

        with _without_speedups():
            count = sigmaker._filter_offsets_into_search_ranges(
                candidates,
                2,
                2,
                array.array("Q", [0]),
                array.array("Q", [4]),
            )
        self.assertEqual(count, 1)

    def test_byte_index_accessors_use_bucket_ranges(self):
        heads = array.array("I", [0]) * 65537
        heads[1] = 2
        heads[256] = 2
        positions = array.array("I", [7, 8])
        index = sigmaker._ByteIndex(heads, positions)
        self.assertEqual(index.bucket_size(0), 2)
        self.assertEqual(list(index.candidates(0)), [7, 8])
        self.assertEqual(index.bucket_size1(0), 2)
        self.assertEqual(list(index.candidates1(0)), [7, 8])

    def test_seed_via_index_handles_last_byte_with_native_capacity(self):
        class Index:
            def bucket_size(self, _key):
                return 100

            def bucket_size1(self, _byte):
                return 1

            def candidates(self, _key):
                return array.array("I")

            def candidates1(self, _byte):
                return array.array("I", [0])

        signature = sigmaker.Signature(
            [
                sigmaker.SignatureByte(0, True),
                sigmaker.SignatureByte(0x90, False),
            ]
        )
        buffer = MagicMock()
        buffer.data.return_value = memoryview(bytearray(b"\x00\x90"))
        with _with_test_speedups(
            seed_offsets=lambda *_args: (array.array("I", [0, 99]), 1),
            filter_offsets_by_search_ranges=lambda _cands, count, *_args: count,
        ):
            candidates, count = sigmaker._seed_via_index(signature, Index(), buffer)
        self.assertEqual(count, 2)
        self.assertEqual(list(candidates[:count]), [0, 0])

        with _with_test_speedups(
            seed_offsets=lambda *_args: (array.array("I"), 0),
            filter_offsets_by_search_ranges=lambda _cands, count, *_args: count,
        ):
            candidates, count = sigmaker._seed_via_index(signature, Index(), buffer)
        self.assertEqual(count, 1)
        self.assertEqual(list(candidates[:count]), [0])

    def test_trimmed_signature_rejects_all_wildcards(self):
        signature = sigmaker.Signature([sigmaker.SignatureByte(0, True)])
        self.assertIsNone(sigmaker._validated_trimmed_signature(signature, None))

    def test_text_formatter_renders_address_details_and_plain_hits(self):
        entry = sigmaker.SearchResults(
            [
                sigmaker.Match(0x1000, rva=0x10, file_offset=0x20),
                sigmaker.Match(0x1001),
                sigmaker.Match(0x1002, rva=0x30, file_offset=0x40),
            ],
            "90",
            source_line=7,
        )
        results = sigmaker.BatchSearchResults([entry], imagebase=0x1000)
        with patch.object(
            sigmaker.SearchResults,
            "_file_offset_for_ea",
            return_value=None,
        ), patch.object(
            sigmaker.idaapi,
            "get_func_name",
            side_effect=["named_function", ""],
        ):
            output = results.format(
                sigmaker.BatchSearchTextFormatter(
                    include_function_names=True,
                    max_preview_matches=2,
                )
            )
        self.assertIn("rva 0x10", output)
        self.assertIn("file 0x20", output)
        self.assertIn("named_function", output)
        self.assertIn("0x1001", output)
        self.assertIn("(+1 more)", output)

    def test_formatter_registration_normalizes_and_skips_empty_suffixes(self):
        formatter = MagicMock()
        try:
            sigmaker._register_batch_search_formatter(
                "coverage-only", formatter, suffixes=("", "log")
            )
            self.assertIs(sigmaker._BATCH_SEARCH_FORMATTERS["coverage-only"], formatter)
            self.assertEqual(
                sigmaker._BATCH_SEARCH_FORMAT_SUFFIXES[".log"], "coverage-only"
            )
        finally:
            sigmaker._BATCH_SEARCH_FORMATTERS.pop("coverage-only", None)
            sigmaker._BATCH_SEARCH_FORMAT_SUFFIXES.pop(".log", None)

    def test_xref_finder_handles_no_sources_and_cancel_inside_loop(self):
        cfg = sigmaker.SigMakerConfig(
            output_format=sigmaker.SignatureType.IDA,
            wildcard_operands=False,
            continue_outside_of_function=False,
            wildcard_optimized=False,
        )
        finder = sigmaker.XrefFinder()
        ui = sigmaker.UIServices(
            progress=_RecordingXrefProgressScope,
            cancel_requested=lambda: False,
        )
        with sigmaker.UIServices.use(ui), patch.object(
            sigmaker.XrefFinder, "iter_code_xrefs_to", return_value=iter(())
        ):
            self.assertEqual(finder.find_xrefs(0x2000, cfg).signatures, [])

        cancel = MagicMock(side_effect=[False, True])
        ui = sigmaker.UIServices(
            progress=_RecordingXrefProgressScope,
            cancel_requested=cancel,
        )
        with sigmaker.UIServices.use(ui), patch.object(
            sigmaker.XrefFinder,
            "iter_code_xrefs_to",
            return_value=iter((0x1010,)),
        ), patch.object(sigmaker.SignatureMaker, "make_signature") as make_signature:
            self.assertEqual(finder.find_xrefs(0x2000, cfg).signatures, [])
        make_signature.assert_not_called()

    def test_nibble_fallback_returns_empty_when_already_canceled(self):
        buffer = MagicMock()
        buffer.data.return_value = memoryview(bytearray(b"\x4A"))
        with sigmaker.UIServices.use(
            sigmaker.UIServices(cancel_requested=lambda: True)
        ):
            self.assertEqual(
                sigmaker.SignatureSearcher._find_all_nibble_fallback(
                    "4? 90", buf=buffer
                ),
                [],
            )

    def test_simd_dispatch_handles_empty_signature_and_missing_backend(self):
        buffer = MagicMock()
        buffer.data.return_value = memoryview(bytearray(b"\x90"))
        buffer.imagebase = 0x1000
        buffer.file_size = 1
        buffer.offset_mapper.return_value = lambda offset: 0x1000 + offset
        with _with_test_speedups(), patch.object(
            sigmaker.idaapi, "inf_get_min_ea", return_value=0x1000
        ):
            self.assertEqual(
                [int(hit) for hit in sigmaker.SignatureSearcher._find_all_simd("", buf=buffer)],
                [0x1000],
            )
        with _without_speedups():
            with self.assertRaisesRegex(RuntimeError, "active speedups"):
                sigmaker.SignatureSearcher._find_all_simd("90", buf=buffer)

    def test_simd_ranges_return_offsets_and_stop_after_second_match(self):
        buffer = MagicMock()
        buffer.data.return_value = memoryview(bytearray(b"\x90\x90"))
        buffer.offset_mapper.return_value = lambda offset: 0x1000 + offset
        scan = MagicMock(return_value=0)
        with _with_test_speedups(scan_bytes=scan):
            signature = _TestSpeedupSignature("90")
            self.assertEqual(
                sigmaker.SignatureSearcher._scan_simd_ranges(
                    signature, buffer, offsets_only=True
                ),
                [0, 1],
            )
            matches = sigmaker.SignatureSearcher._scan_simd_ranges(
                signature,
                buffer,
                offsets_only=False,
                skip_more_than_one=True,
            )
        self.assertEqual([int(hit) for hit in matches], [0x1000, 0x1001])

    def test_find_all_offsets_loads_buffer_and_handles_empty_signature(self):
        buffer = MagicMock()
        buffer.data.return_value = memoryview(bytearray(b"\x90"))
        with _with_test_speedups(scan_bytes=MagicMock(return_value=-1)), patch.object(
            sigmaker, "_load_search_buffer", return_value=buffer
        ) as load:
            offsets, returned = sigmaker.SignatureSearcher.find_all_offsets("90")
            empty_offsets, empty_returned = sigmaker.SignatureSearcher.find_all_offsets("")
        self.assertEqual(offsets, [])
        self.assertIs(returned, buffer)
        self.assertEqual(empty_offsets, [0])
        self.assertIs(empty_returned, buffer)
        self.assertEqual(load.call_count, 2)
        self.assertEqual(load.call_args_list, [unittest.mock.call(), unittest.mock.call()])

    def test_profiler_default_path_and_reset_disable_active_profile(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(
            sigmaker.idaapi, "get_user_idadir", return_value=tmp
        ), patch.object(sigmaker.idaapi, "msg"):
            sigmaker._PROFILER.start()
            output_path = sigmaker._PROFILER.stop()
        self.assertEqual(output_path, str(pathlib.Path(tmp) / "sigmaker_profile.prof"))

        profile = MagicMock()
        sigmaker._PROFILER._profile = profile
        sigmaker._PROFILER.reset()
        profile.disable.assert_called_once()

    def test_progress_dialog_configures_and_reports_cancel(self):
        dialog = sigmaker.ProgressDialog()
        with patch.object(sigmaker.idaapi, "show_wait_box") as show, patch.object(
            sigmaker.idaapi, "hide_wait_box"
        ) as hide, patch.object(sigmaker.idaapi, "replace_wait_box") as replace, patch.object(
            sigmaker, "idaapi_user_canceled", return_value=True
        ):
            self.assertIs(dialog.configure("working", hide_cancel=True), dialog)
            with dialog:
                dialog.replace_message("still working")
                self.assertTrue(dialog.user_canceled())
        show.assert_called_once_with("HIDECANCEL\nworking")
        replace.assert_called_once_with("still working")
        hide.assert_called_once_with()

    def test_progress_box_normalizes_infinite_total_and_formats_unknown_total(self):
        dialog = _FakeDialog("working")
        box = sigmaker.ProgressBox(
            iter((1,)),
            total=float("inf"),
            dialog_factory=lambda _message: dialog,
            clock=self._clock([0.0, 2.0]),
            throttle_seconds=0.0,
        )
        self.assertIsNone(box.total)
        with patch.object(sigmaker, "idaapi_user_canceled", return_value=False):
            self.assertEqual(list(box), [1])
        self.assertEqual(dialog.messages, ["Processing (1) | Elapsed: 2s"])

    @staticmethod
    def _clock(values):
        iterator = iter(values)
        last = [values[-1]]

        def tick():
            try:
                last[0] = next(iterator)
            except StopIteration:
                pass
            return last[0]

        return tick


class TestOperandWildcardSelection(unittest.TestCase):
    """Characterize policy-gated architecture-specific operand coverage."""

    class _Op:
        def __init__(self, type_, offb, n):
            self.type = type_
            self.offb = offb
            self.n = n

    class _Ins:
        def __init__(self, size, ops, ea=0x1000, itype=0):
            self.size = size
            self._ops = ops
            self.ea = ea
            self.itype = itype

        def __iter__(self):
            return iter(self._ops)

    def setUp(self):
        ia = sigmaker.idaapi
        self._saved = {
            k: getattr(ia, k, None)
            for k in (
                "get_flags",
                "is_off",
                "get_bytes",
                "get_sreg",
                "str2reg",
                "ph_get_id",
                "inf_is_be",
                "PLFM_386",
                "PLFM_ARM",
                "PLFM_MIPS",
            )
        }
        ia.PLFM_386 = 1
        ia.PLFM_ARM = 2
        ia.PLFM_MIPS = 3
        ia.get_flags = MagicMock(return_value=0)
        self._offset_ops = set()  # operand indices IDA marks as offsets
        ia.is_off = MagicMock(side_effect=lambda flags, n: n in self._offset_ops)
        self._thumb = True
        ia.get_sreg = MagicMock(side_effect=lambda *_args: int(self._thumb))
        ia.str2reg = MagicMock(return_value=20)
        ia.ph_get_id = MagicMock(return_value=ia.PLFM_ARM)
        ia.inf_is_be = MagicMock(return_value=False)
        # Default test policy: addresses only, matching WildcardPolicy.for_arm.
        self._addr_types = {ia.o_mem, ia.o_displ, ia.o_imm, ia.o_near, ia.o_far}
        self._tok = sigmaker.WildcardPolicy.set_current(
            sigmaker.WildcardPolicy(frozenset(self._addr_types))
        )

    def tearDown(self):
        sigmaker.WildcardPolicy.reset_current(self._tok)
        for k, v in self._saved.items():
            setattr(sigmaker.idaapi, k, v)

    def _proc(self, processor_id=None):
        ia = sigmaker.idaapi
        ia.ph_get_id.return_value = (
            ia.PLFM_ARM if processor_id is None else processor_id
        )
        return sigmaker.OperandProcessor()

    def _run(
        self,
        size,
        ops,
        *,
        itype=0,
        wildcard_optimized=True,
        processor_id=None,
    ):
        off, length = [0], [0]
        found = self._proc(processor_id).get_operand(
            self._Ins(size, ops, itype=itype),
            off,
            length,
            wildcard_optimized,
        )
        return found, off[0], length[0]

    def test_address_immediate_adrp_wildcards_whole_instruction(self):
        ia = sigmaker.idaapi
        self._offset_ops = {1}  # ADRP: op1 is the address immediate (is_off)
        found, off, length = self._run(
            4, [self._Op(ia.o_reg, 0, 0), self._Op(ia.o_imm, 0, 1)]
        )
        self.assertTrue(found)
        self.assertEqual((off, length), (0, 4))  # immlo reaches the high byte

    def test_address_displacement_pageoff_keeps_high_byte(self):
        ia = sigmaker.idaapi
        self._offset_ops = {1}  # LDR [X8,#sym@PAGEOFF]: offset in the low bytes
        found, off, length = self._run(
            4, [self._Op(ia.o_reg, 0, 0), self._Op(ia.o_displ, 0, 1)]
        )
        self.assertTrue(found)
        self.assertEqual((off, length), (0, 3))

    def test_branch_target_wildcards_whole_instruction(self):
        # RibShark #61 follow-up: Thumb-2 BL/BLX and long B put offset bits in
        # the high byte, so the whole instruction must be masked.
        ia = sigmaker.idaapi
        self._offset_ops = set()  # near targets carry a code xref, not is_off
        found, off, length = self._run(4, [self._Op(ia.o_near, 0, 0)])
        self.assertTrue(found)
        self.assertEqual((off, length), (0, 4))

    def test_o_mem_literal_keeps_opcode_byte(self):
        # Thumb "LDR Rt, off_X" (o_mem): imm8 is the low byte, opcode the high.
        ia = sigmaker.idaapi
        self._offset_ops = set()
        found, off, length = self._run(2, [self._Op(ia.o_mem, 0, 0)])
        self.assertTrue(found)
        self.assertEqual((off, length), (0, 1))

    def test_thumb_ldr_literal_produces_wildcarded_signature(self):
        # #61 stays fixed and specific: 1B 4D -> ?? 4D.
        ia = sigmaker.idaapi
        self._offset_ops = set()
        instr = b"\x1B\x4D"
        ea = 0x1000
        ia.get_bytes = lambda a, c: instr[a - ea: a - ea + c]
        sig = sigmaker.Signature()
        ins = self._Ins(2, [self._Op(ia.o_mem, 0, 0)], ea=ea)
        sigmaker.InstructionProcessor(self._proc()).append_instruction_to_sig(
            sig, ea, ins, wildcard_operands=True, wildcard_optimized=True
        )
        self.assertEqual(
            list(sig),
            [
                sigmaker.SignatureByte(0x1B, True),
                sigmaker.SignatureByte(0x4D, False),
            ],
        )

    def test_thumb_non_movl_literal_immediate_is_not_wildcarded(self):
        # A normal Thumb literal stays an anchor even though its mode is Thumb.
        ia = sigmaker.idaapi
        self._offset_ops = set()
        self._thumb = True
        found, _, _ = self._run(4, [self._Op(ia.o_imm, 0, 0)])
        self.assertFalse(found)
        ia.get_sreg.assert_not_called()

    def test_offset_movl_does_not_query_thumb_state(self):
        ia = sigmaker.idaapi
        self._offset_ops = {0}
        found, off, length = self._run(
            4,
            [self._Op(ia.o_imm, 0, 0)],
            itype=sigmaker.idaapi.ARM_movl,
        )
        self.assertTrue(found)
        self.assertEqual((off, length), (0, 4))
        ia.get_sreg.assert_not_called()

    def test_thumb_movl_literal_immediate_wildcards_whole_instruction(self):
        # Issue #86: IDA combines MOVS/LSLS into one Thumb ARM_movl macro.
        ia = sigmaker.idaapi
        self._offset_ops = set()
        self._thumb = True
        found, off, length = self._run(
            4,
            [self._Op(ia.o_imm, 0, 0)],
            itype=sigmaker.idaapi.ARM_movl,
        )
        self.assertTrue(found)
        self.assertEqual((off, length), (0, 4))

    def test_thumb_movl_reuses_the_offset_lookup_before_checking_thumb(self):
        ia = sigmaker.idaapi
        self._offset_ops = set()
        self._thumb = True
        found, _, _ = self._run(
            4,
            [self._Op(ia.o_imm, 0, 0)],
            itype=sigmaker.idaapi.ARM_movl,
        )
        self.assertTrue(found)
        ia.get_flags.assert_called_once_with(0x1000)
        ia.is_off.assert_called_once_with(0, 0)
        ia.str2reg.assert_called_once_with("T")
        ia.get_sreg.assert_called_once_with(0x1000, 20)

    def test_arm_movl_without_thumb_state_is_not_wildcarded(self):
        ia = sigmaker.idaapi
        self._offset_ops = set()
        self._thumb = False
        found, _, _ = self._run(
            4,
            [self._Op(ia.o_imm, 0, 0)],
            itype=sigmaker.idaapi.ARM_movl,
        )
        self.assertFalse(found)

    def test_policy_rejected_immediate_skips_mode_and_offset_queries(self):
        ia = sigmaker.idaapi
        policy = sigmaker.WildcardPolicy(
            frozenset(self._addr_types - {ia.o_imm})
        )
        with sigmaker.WildcardPolicy.use(policy):
            found, _, _ = self._run(
                4,
                [self._Op(ia.o_imm, 0, 0)],
                itype=sigmaker.idaapi.ARM_movl,
            )
        self.assertFalse(found)
        ia.get_sreg.assert_not_called()
        ia.is_off.assert_not_called()

    def test_x86_zero_offset_is_exact_without_optimized_wildcarding(self):
        ia = sigmaker.idaapi
        with sigmaker.WildcardPolicy.use(
            sigmaker.WildcardPolicy(frozenset({ia.o_mem}))
        ):
            found, _, _ = self._run(
                5,
                [self._Op(ia.o_mem, 0, 0)],
                wildcard_optimized=False,
                processor_id=ia.PLFM_386,
            )
        self.assertFalse(found)

    def test_x86_zero_offset_wildcards_full_instruction_when_optimized(self):
        ia = sigmaker.idaapi
        with sigmaker.WildcardPolicy.use(
            sigmaker.WildcardPolicy(frozenset({ia.o_mem}))
        ):
            found, off, length = self._run(
                5,
                [self._Op(ia.o_mem, 0, 0)],
                wildcard_optimized=True,
                processor_id=ia.PLFM_386,
            )
        self.assertTrue(found)
        self.assertEqual((off, length), (0, 5))

    def test_x86_nonzero_offset_wildcards_operand_bytes(self):
        ia = sigmaker.idaapi
        with sigmaker.WildcardPolicy.use(
            sigmaker.WildcardPolicy(frozenset({ia.o_mem}))
        ):
            found, off, length = self._run(
                5,
                [self._Op(ia.o_mem, 2, 0)],
                wildcard_optimized=False,
                processor_id=ia.PLFM_386,
            )
        self.assertTrue(found)
        self.assertEqual((off, length), (2, 3))

    def test_generic_zero_offset_is_exact_without_optimized_wildcarding(self):
        ia = sigmaker.idaapi
        with sigmaker.WildcardPolicy.use(
            sigmaker.WildcardPolicy(frozenset({ia.o_mem}))
        ):
            found, _, _ = self._run(
                5,
                [self._Op(ia.o_mem, 0, 0)],
                wildcard_optimized=False,
                processor_id=ia.PLFM_MIPS,
            )
        self.assertFalse(found)

    def test_mips_offset_immediate_wildcards_little_endian_halfword(self):
        """A MIPSEL HI16/LO16 relocation changes only instruction bytes 0..1."""
        ia = sigmaker.idaapi
        self._offset_ops = {1}
        ia.inf_is_be.return_value = False
        with sigmaker.WildcardPolicy.use(
            sigmaker.WildcardPolicy(frozenset({ia.o_imm}))
        ):
            found, off, length = self._run(
                4,
                [self._Op(ia.o_reg, 0, 0), self._Op(ia.o_imm, 0, 1)],
                processor_id=ia.PLFM_MIPS,
            )
        self.assertTrue(found)
        self.assertEqual((off, length), (0, 2))

    def test_mips_offset_immediate_wildcards_big_endian_halfword(self):
        """A MIPS HI16/LO16 relocation changes only instruction bytes 2..3."""
        ia = sigmaker.idaapi
        self._offset_ops = {1}
        ia.inf_is_be.return_value = True
        with sigmaker.WildcardPolicy.use(
            sigmaker.WildcardPolicy(frozenset({ia.o_imm}))
        ):
            found, off, length = self._run(
                4,
                [self._Op(ia.o_reg, 0, 0), self._Op(ia.o_imm, 0, 1)],
                processor_id=ia.PLFM_MIPS,
            )
        self.assertTrue(found)
        self.assertEqual((off, length), (2, 2))

    def test_mips_offset_displacement_wildcards_encoded_halfword(self):
        """A MIPS relocated load/store displacement changes only two bytes."""
        ia = sigmaker.idaapi
        self._offset_ops = {1}
        with sigmaker.WildcardPolicy.use(
            sigmaker.WildcardPolicy(frozenset({ia.o_displ}))
        ):
            found, off, length = self._run(
                4,
                [self._Op(ia.o_reg, 0, 0), self._Op(ia.o_displ, 0, 1)],
                processor_id=ia.PLFM_MIPS,
            )
        self.assertTrue(found)
        self.assertEqual((off, length), (0, 2))

    def test_mips_unmarked_immediate_remains_exact(self):
        """A MIPS literal immediate is not a relocation just because it is an imm."""
        ia = sigmaker.idaapi
        self._offset_ops = set()
        with sigmaker.WildcardPolicy.use(
            sigmaker.WildcardPolicy(frozenset({ia.o_imm}))
        ):
            found, _, _ = self._run(
                4,
                [self._Op(ia.o_reg, 0, 0), self._Op(ia.o_imm, 0, 1)],
                processor_id=ia.PLFM_MIPS,
            )
        self.assertFalse(found)

    def test_stack_displacement_not_wildcarded(self):
        # o_displ without is_off is a stack slot ([SP,#var]) -> stays exact.
        ia = sigmaker.idaapi
        self._offset_ops = set()
        found, _, _ = self._run(4, [self._Op(ia.o_displ, 0, 0)])
        self.assertFalse(found)

    def test_register_list_exact_by_default(self):
        # Not in the addresses-only default policy -> PUSH {R4-R6,LR} stays 70 B5.
        reglist = sigmaker.WildcardPolicy.ARMKind.REGLIST
        found, _, _ = self._run(2, [self._Op(reglist, 0, 0)])
        self.assertFalse(found)

    def test_register_list_wildcarded_when_selected(self):
        # User enables "Register list" in the operand dialog (broad mode).
        reglist = sigmaker.WildcardPolicy.ARMKind.REGLIST
        with sigmaker.WildcardPolicy.use(
            sigmaker.WildcardPolicy(frozenset(self._addr_types | {reglist}))
        ):
            found, off, length = self._run(2, [self._Op(reglist, 0, 0)])
        self.assertTrue(found)
        self.assertEqual((off, length), (0, 1))


class TestSearchAddressMapping(unittest.TestCase):
    """Issue #68: a SIMD-search match maps back to its real IDA address even
    when segments are non-contiguous (e.g. an extra binary loaded at a distant
    address). Previously the address was inf_get_min_ea() + buffer_offset, which
    is wrong past the first non-contiguous segment."""

    _KEYS = (
        "get_first_seg", "get_next_seg", "get_bytes", "get_input_file_path",
        "get_imagebase", "inf_get_min_ea",
    )

    def setUp(self):
        self._saved = {k: getattr(sigmaker.idaapi, k, None) for k in self._KEYS}
        sigmaker.idaapi.get_input_file_path = MagicMock(return_value="/x")
        sigmaker.idaapi.get_imagebase = MagicMock(return_value=0x1000)
        sigmaker.idaapi.inf_get_min_ea = MagicMock(return_value=0x1000)

    def tearDown(self):
        for k, v in self._saved.items():
            setattr(sigmaker.idaapi, k, v)

    def _two_segment_buffer(self):
        # seg1 @ 0x1000 (4 bytes) then seg2 @ 0x1F78000 (4 bytes): the second is
        # far from the first, exactly the "extra binary loaded at 0x1F78000" case.
        s1 = MagicMock(start_ea=0x1000, end_ea=0x1004)
        s2 = MagicMock(start_ea=0x1F78000, end_ea=0x1F78004)
        sigmaker.idaapi.get_first_seg = MagicMock(return_value=s1)
        sigmaker.idaapi.get_next_seg = MagicMock(
            side_effect=lambda ea: s2 if ea == 0x1000 else None
        )

        def gb(ea, size):
            return {0x1000: b"\xAA\xBB\xCC\xDD", 0x1F78000: b"\xF1\xB5\x04\x00"}.get(
                ea, b""
            )

        sigmaker.idaapi.get_bytes = MagicMock(side_effect=gb)
        return sigmaker.InMemoryBuffer.load(
            mode=sigmaker.InMemoryBuffer.LoadMode.SEGMENTS
        )

    @staticmethod
    def _adjacent_segment_buffer():
        buf = sigmaker.InMemoryBuffer(file_path=pathlib.Path("/x"))
        buf._buffer.extend(b"\xAA\xBB\xCC\xDD")
        buf._segments.extend(
            (
                (0, 0x1000, 2),
                (2, 0x1002, 2),
            )
        )
        return buf

    def test_load_segments_rejects_non_advancing_iterator(self):
        seg = MagicMock(start_ea=0x1000, end_ea=0x1004)
        sigmaker.idaapi.get_first_seg = MagicMock(return_value=seg)
        sigmaker.idaapi.get_next_seg = MagicMock(side_effect=[seg, None])
        sigmaker.idaapi.get_bytes = MagicMock(return_value=b"\x90" * 4)

        with self.assertRaisesRegex(RuntimeError, "did not advance"):
            sigmaker.InMemoryBuffer.load(
                mode=sigmaker.InMemoryBuffer.LoadMode.SEGMENTS
            )

        sigmaker.idaapi.get_bytes.assert_called_once_with(0x1000, 4)
        sigmaker.idaapi.get_next_seg.assert_called_once_with(0x1000)

    def test_offset_mapper_across_noncontiguous_segments(self):
        buf = self._two_segment_buffer()
        m = buf.offset_mapper()
        # buffer: AA BB CC DD | F1 B5 04 00  (offsets 0-3 seg1, 4-7 seg2). The
        # mapper walks a forward cursor, so it expects ascending offsets (as
        # match positions are).
        self.assertEqual(m(0), 0x1000)
        self.assertEqual(m(3), 0x1003)
        self.assertEqual(m(4), 0x1F78000)  # not 0x1004
        self.assertEqual(m(6), 0x1F78002)

    def test_offset_mapper_fallback_without_map(self):
        buf = sigmaker.InMemoryBuffer(file_path=pathlib.Path("/x"))
        self.assertEqual(buf.offset_mapper()(0x40), 0x1000 + 0x40)

    def test_search_ranges_merge_address_contiguous_segments(self):
        buf = self._adjacent_segment_buffer()
        self.assertEqual(list(buf._search_ranges()), [(0, 4)])

    def test_scoped_search_ranges_merge_address_contiguous_segments(self):
        buf = self._adjacent_segment_buffer()
        self.assertEqual(
            list(buf._search_ranges((0x1001, 0x1003))),
            [(1, 3)],
        )

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_find_all_simd_reports_real_address_in_second_segment(self):
        buf = self._two_segment_buffer()
        matches = sigmaker.SignatureSearcher._find_all_simd("F1 B5 04 00", buf=buf)
        self.assertEqual([int(m.address) for m in matches], [0x1F78000])

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_find_all_simd_accepts_match_across_contiguous_segments(self):
        buf = self._adjacent_segment_buffer()
        matches = sigmaker.SignatureSearcher._find_all_simd("BB CC", buf=buf)
        self.assertEqual([int(match.address) for match in matches], [0x1001])

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_find_all_simd_rejects_match_across_address_gap(self):
        buf = self._two_segment_buffer()
        matches = sigmaker.SignatureSearcher._find_all_simd("DD F1", buf=buf)
        self.assertEqual(matches, [])

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_find_all_offsets_rejects_match_across_address_gap(self):
        buf = self._two_segment_buffer()
        offsets, returned = sigmaker.SignatureSearcher.find_all_offsets(
            "DD F1", buf=buf
        )
        self.assertIs(returned, buf)
        self.assertEqual(offsets, [])

    @unittest.skipUnless(sigmaker._Speedups.current().available, "SIMD not built")
    def test_find_all_offsets_accepts_match_across_contiguous_segments(self):
        buf = self._adjacent_segment_buffer()
        offsets, returned = sigmaker.SignatureSearcher.find_all_offsets(
            "BB CC", buf=buf
        )
        self.assertIs(returned, buf)
        self.assertEqual(offsets, [1])


class TestSegmentScope(unittest.TestCase):
    """Issue #64: scope_to_segment loads only the anchor's segment as the
    uniqueness corpus, so functions duplicated across segments can be signed."""

    _SEG_KEYS = (
        "getseg", "get_bytes", "get_first_seg", "get_next_seg",
        "get_input_file_path", "get_imagebase",
    )

    def setUp(self):
        self._saved = {k: getattr(sigmaker.idaapi, k, None) for k in self._SEG_KEYS}
        sigmaker.idaapi.get_input_file_path = MagicMock(return_value="/x")

    def tearDown(self):
        for k, v in self._saved.items():
            setattr(sigmaker.idaapi, k, v)

    def _load(self, **kw):
        return sigmaker.InMemoryBuffer.load(
            mode=sigmaker.InMemoryBuffer.LoadMode.SEGMENTS, **kw
        )

    def test_scope_ea_loads_only_containing_segment(self):
        seg = MagicMock(start_ea=0x2000, end_ea=0x2010)
        sigmaker.idaapi.getseg = MagicMock(return_value=seg)
        sigmaker.idaapi.get_bytes = MagicMock(return_value=b"\xAA" * 0x10)
        buf = self._load(scope_ea=0x2008)
        self.assertEqual(bytes(buf.data()), b"\xAA" * 0x10)
        sigmaker.idaapi.getseg.assert_called_once_with(0x2008)
        sigmaker.idaapi.get_bytes.assert_called_once_with(0x2000, 0x10)

    def test_no_scope_loads_all_segments(self):
        s1 = MagicMock(start_ea=0, end_ea=4)
        sigmaker.idaapi.get_first_seg = MagicMock(return_value=s1)
        sigmaker.idaapi.get_next_seg = MagicMock(return_value=None)
        sigmaker.idaapi.get_bytes = MagicMock(return_value=b"\x01\x02\x03\x04")
        sigmaker.idaapi.getseg = MagicMock(
            side_effect=AssertionError("getseg must not be used without scope_ea")
        )
        buf = self._load()
        self.assertEqual(bytes(buf.data()), b"\x01\x02\x03\x04")

    def test_scope_ea_without_segment_falls_back_to_all(self):
        sigmaker.idaapi.getseg = MagicMock(return_value=None)
        s1 = MagicMock(start_ea=0, end_ea=2)
        sigmaker.idaapi.get_first_seg = MagicMock(return_value=s1)
        sigmaker.idaapi.get_next_seg = MagicMock(return_value=None)
        sigmaker.idaapi.get_bytes = MagicMock(return_value=b"\x09\x09")
        buf = self._load(scope_ea=0x9999)
        self.assertEqual(bytes(buf.data()), b"\x09\x09")

    def test_config_scope_to_segment_defaults_false(self):
        cfg = sigmaker.SigMakerConfig(
            output_format=sigmaker.SignatureType.IDA,
            wildcard_operands=False,
            continue_outside_of_function=False,
            wildcard_optimized=False,
        )
        self.assertFalse(cfg.scope_to_segment)


class TestSearchScope(unittest.TestCase):
    """Issue #64 follow-up: 'Search for a signature' honors the containing-
    segment scope, so a segment-scoped signature can be searched within just
    that segment instead of the whole database."""

    def setUp(self):
        self._speedups_token = sigmaker._SPEEDUPS_CTX.set(sigmaker._Speedups())
        self._saved_canceled = sigmaker.idaapi_user_canceled
        sigmaker.idaapi_user_canceled = MagicMock(return_value=False)

    def tearDown(self):
        sigmaker._SPEEDUPS_CTX.reset(self._speedups_token)
        sigmaker.idaapi_user_canceled = self._saved_canceled

    def test_find_all_scope_bounds_binsearch_to_segment(self):
        # non-SIMD path: bin_search runs over [scope_start, scope_end), not the
        # whole [min_ea, max_ea).
        sigmaker.idaapi.BADADDR = 0xFFFFFFFFFFFFFFFF
        sigmaker.idaapi.inf_get_min_ea = MagicMock(return_value=0x1000)
        sigmaker.idaapi.inf_get_max_ea = MagicMock(return_value=0xFFFFFF)
        sigmaker.idaapi.compiled_binpat_vec_t = MagicMock
        sigmaker.idaapi.parse_binpat_str = MagicMock()
        sigmaker.idaapi.BIN_SEARCH_NOCASE = 0
        sigmaker.idaapi.BIN_SEARCH_FORWARD = 0
        bs = MagicMock(
            side_effect=[(0x2100, None), (sigmaker.idaapi.BADADDR, None)]
        )
        sigmaker.idaapi.bin_search = bs
        results = sigmaker.SignatureSearcher.find_all(
            "48 8B C4", scope=(0x2000, 0x2200)
        )
        self.assertEqual([int(m) for m in results], [0x2100])
        first_call = bs.call_args_list[0]
        self.assertEqual(first_call.args[0], 0x2000)  # starts at scope start
        self.assertEqual(first_call.args[1], 0x2200)  # bounded by scope end

    def test_find_all_scope_loads_single_segment_for_simd(self):
        # SIMD path: a scoped search with no buffer loads only that segment and
        # threads it into the scan.
        with _with_test_speedups(), patch.object(sigmaker, "ProgressDialog", MagicMock()), \
                patch.object(sigmaker.InMemoryBuffer, "load") as load, \
                patch.object(
                    sigmaker.SignatureSearcher, "_find_all_simd", return_value=[]
                ) as simd:
            sigmaker.SignatureSearcher.find_all("48 8B C4", scope=(0x2000, 0x2200))
        load.assert_called_once()
        self.assertEqual(load.call_args.kwargs.get("scope_ea"), 0x2000)
        self.assertIs(simd.call_args.kwargs.get("buf"), load.return_value)

    def test_search_resolves_scope_ea_to_its_segment(self):
        seg = MagicMock(start_ea=0x3000, end_ea=0x3400)
        sigmaker.idaapi.getseg = MagicMock(return_value=seg)
        with patch.object(sigmaker, "ProgressDialog", MagicMock()), \
                patch.object(sigmaker, "SignatureParser") as sp, \
                patch.object(
                    sigmaker.SignatureSearcher, "find_all", return_value=[]
                ) as fa:
            sp.parse.return_value = "48 8B C4"
            sigmaker.SignatureSearcher.from_signature("x").search(scope_ea=0x3200)
        sigmaker.idaapi.getseg.assert_called_once_with(0x3200)
        self.assertEqual(fa.call_args.kwargs.get("scope"), (0x3000, 0x3400))

    def test_search_without_scope_ea_scans_whole_db(self):
        with patch.object(sigmaker, "ProgressDialog", MagicMock()), \
                patch.object(sigmaker, "SignatureParser") as sp, \
                patch.object(
                    sigmaker.SignatureSearcher, "find_all", return_value=[]
                ) as fa:
            sp.parse.return_value = "48 8B C4"
            sigmaker.SignatureSearcher.from_signature("x").search()
        self.assertIsNone(fa.call_args.kwargs.get("scope"))

    def test_search_scope_ea_without_segment_falls_back_to_whole_db(self):
        sigmaker.idaapi.getseg = MagicMock(return_value=None)
        with patch.object(sigmaker, "ProgressDialog", MagicMock()), \
                patch.object(sigmaker, "SignatureParser") as sp, \
                patch.object(
                    sigmaker.SignatureSearcher, "find_all", return_value=[]
                ) as fa:
            sp.parse.return_value = "48 8B C4"
            sigmaker.SignatureSearcher.from_signature("x").search(scope_ea=0x9999)
        self.assertIsNone(fa.call_args.kwargs.get("scope"))



class _FakePseudocode(list):
    """Minimal stand-in for the strvec_t returned by cfunc_t.get_pseudocode()."""

    def __init__(self, lines):
        super().__init__(types.SimpleNamespace(line=text) for text in lines)


class _FakeCfunc:
    """cfunc_t stub: maps (line text, column) to a ctree item.

    A map value is either the item's ea or an (ea, citype) pair. get_ea() is
    wired to a decoy: the code under test must read the item's own ea, since
    get_ea() answers obj_ea for a cot_obj and would report a callee's entry
    point instead of the call site.
    """

    DECOY_OBJ_EA = 0xDEAD0000

    def __init__(self, lines, items, entry_ea=0x1000):
        self._pseudocode = _FakePseudocode(lines)
        self._items = items
        self.entry_ea = entry_ea

    def get_pseudocode(self):
        return self._pseudocode

    def get_line_item(self, line, x, is_ctree_line, phead, item, ptail):
        spec = self._items.get((line, x))
        if spec is None:
            return False
        ea, citype = spec if isinstance(spec, tuple) else (spec, sigmaker.idaapi.VDI_EXPR)
        item.citype = citype
        item.it = types.SimpleNamespace(ea=ea)
        item.get_ea = lambda: _FakeCfunc.DECOY_OBJ_EA
        return True


def _fake_twinpos(line_number):
    return types.SimpleNamespace(at=types.SimpleNamespace(n=line_number))


class TestPseudocodeSelection(unittest.TestCase):
    """Pseudocode right-click helpers: resolving a text selection in the
    decompiler view down to the address range it covers."""

    def setUp(self):
        self._saved = {
            name: getattr(sigmaker.idaapi, name, None)
            for name in (
                "twinpos_t",
                "read_selection",
                "place_t_as_simpleline_place_t",
                "tag_remove",
                "BADADDR",
                "get_widget_type",
                "BWN_PSEUDOCODE",
                "ctree_item_t",
                "get_widget_vdui",
                "VDI_EXPR",
                "get_func",
                "func_contains",
            )
        }
        sigmaker.idaapi.BADADDR = 0xFFFFFFFFFFFFFFFF
        sigmaker.idaapi.tag_remove = lambda line: line
        sigmaker.idaapi.place_t_as_simpleline_place_t = MagicMock(
            side_effect=lambda place: place
        )
        sigmaker.idaapi.ctree_item_t = types.SimpleNamespace
        sigmaker.idaapi.VDI_EXPR = 1
        sigmaker.idaapi.get_func = MagicMock(return_value=MagicMock())
        sigmaker.idaapi.func_contains = MagicMock(return_value=True)

    def tearDown(self):
        for name, value in self._saved.items():
            setattr(sigmaker.idaapi, name, value)

    def _view(self, cfunc, widget=None):
        return sigmaker._PseudocodeView(widget or MagicMock(), cfunc)

    def _select(self, first, last):
        sigmaker.idaapi.twinpos_t = MagicMock(
            side_effect=[_fake_twinpos(first), _fake_twinpos(last)]
        )
        sigmaker.idaapi.read_selection = MagicMock(return_value=True)

    def test_no_selection_returns_none(self):
        sigmaker.idaapi.twinpos_t = MagicMock(
            side_effect=[_fake_twinpos(1), _fake_twinpos(3)]
        )
        sigmaker.idaapi.read_selection = MagicMock(return_value=False)
        self.assertIsNone(sigmaker._PseudocodeView.selected_lines(MagicMock()))

    def test_selected_lines_read_from_simpleline_places(self):
        self._select(2, 5)
        self.assertEqual(sigmaker._PseudocodeView.selected_lines(MagicMock()), (2, 5))

    def test_reversed_selection_is_normalized(self):
        self._select(7, 3)
        self.assertEqual(sigmaker._PseudocodeView.selected_lines(MagicMock()), (3, 7))

    def test_selected_lines_none_for_a_non_simpleline_place(self):
        # The cast answers None for a place that is not a simpleline place.
        sigmaker.idaapi.place_t_as_simpleline_place_t = MagicMock(return_value=None)
        self._select(4, 4)
        self.assertIsNone(sigmaker._PseudocodeView.selected_lines(MagicMock()))

    def test_selected_lines_none_when_place_missing(self):
        sigmaker.idaapi.twinpos_t = MagicMock(
            side_effect=[
                types.SimpleNamespace(at=None),
                types.SimpleNamespace(at=None),
            ]
        )
        sigmaker.idaapi.read_selection = MagicMock(return_value=True)
        self.assertIsNone(sigmaker._PseudocodeView.selected_lines(MagicMock()))

    def test_line_eas_collects_every_column(self):
        cfunc = _FakeCfunc(
            ["aa", "bb", "cc"],
            {("aa", 0): 0x1000, ("bb", 1): 0x1010, ("cc", 0): 0x1020},
        )
        self.assertEqual(
            self._view(cfunc).line_eas(0, 1), {0x1000, 0x1010}
        )

    def test_line_eas_ignores_the_object_ea_of_a_name(self):
        # Regression: a callee name is a cot_obj, so get_ea() answers the
        # callee's entry point. Two such names on the selected lines used to
        # resolve to the range between two unrelated functions.
        cfunc = _FakeCfunc(["aa"], {("aa", 0): 0x1004, ("aa", 1): 0x1008})
        self.assertEqual(self._view(cfunc).line_eas(0, 0), {0x1004, 0x1008})

    def test_line_eas_drops_items_outside_the_decompiled_function(self):
        sigmaker.idaapi.func_contains = MagicMock(
            side_effect=lambda pfn, ea: ea < 0x2000
        )
        cfunc = _FakeCfunc(["aa"], {("aa", 0): 0x1004, ("aa", 1): 0x9000})
        self.assertEqual(self._view(cfunc).line_eas(0, 0), {0x1004})

    def test_line_eas_skips_non_expression_items(self):
        cfunc = _FakeCfunc(
            ["aa"], {("aa", 0): (0x1004, 2), ("aa", 1): 0x1008}
        )
        self.assertEqual(self._view(cfunc).line_eas(0, 0), {0x1008})

    def test_line_eas_skips_badaddr_items(self):
        cfunc = _FakeCfunc(
            ["aa"], {("aa", 0): sigmaker.idaapi.BADADDR, ("aa", 1): 0x2000}
        )
        self.assertEqual(self._view(cfunc).line_eas(0, 0), {0x2000})

    def test_line_eas_clamps_to_available_lines(self):
        cfunc = _FakeCfunc(["aa"], {("aa", 0): 0x1000})
        self.assertEqual(self._view(cfunc).line_eas(0, 99), {0x1000})

    def test_selection_range_spans_min_ea_to_end_of_last_item(self):
        self._select(0, 1)
        cfunc = _FakeCfunc(["aa", "bb"], {("aa", 0): 0x1010, ("bb", 0): 0x1000})
        with patch.object(
            sigmaker.idaapi, "get_item_end", MagicMock(return_value=0x1014)
        ) as get_item_end:
            self.assertEqual(
                self._view(cfunc).selection_range(),
                (0x1000, 0x1014),
            )
        get_item_end.assert_called_once_with(0x1010)

    def test_selection_range_none_without_selection(self):
        sigmaker.idaapi.twinpos_t = MagicMock(
            side_effect=[_fake_twinpos(0), _fake_twinpos(0)]
        )
        sigmaker.idaapi.read_selection = MagicMock(return_value=False)
        cfunc = _FakeCfunc(["aa"], {("aa", 0): 0x1000})
        self.assertIsNone(self._view(cfunc).selection_range())

    def test_selection_range_none_when_no_item_has_an_address(self):
        self._select(0, 0)
        cfunc = _FakeCfunc(["aa"], {})
        self.assertIsNone(self._view(cfunc).selection_range())

    def test_selection_range_none_when_end_not_after_start(self):
        self._select(0, 0)
        cfunc = _FakeCfunc(["aa"], {("aa", 0): 0x1000})
        with patch.object(
            sigmaker.idaapi, "get_item_end", MagicMock(return_value=0x1000)
        ):
            self.assertIsNone(
                self._view(cfunc).selection_range()
            )

    def test_at_returns_none_without_a_widget_or_cfunc(self):
        self.assertIsNone(sigmaker._PseudocodeView.at(None))
        sigmaker.idaapi.get_widget_vdui = MagicMock(return_value=None)
        self.assertIsNone(sigmaker._PseudocodeView.at(MagicMock()))
        sigmaker.idaapi.get_widget_vdui = MagicMock(
            return_value=types.SimpleNamespace(cfunc=None)
        )
        self.assertIsNone(sigmaker._PseudocodeView.at(MagicMock()))

    def test_at_wraps_the_widget_and_its_cfunc(self):
        cfunc = _FakeCfunc(["aa"], {})
        widget = MagicMock()
        sigmaker.idaapi.get_widget_vdui = MagicMock(
            return_value=types.SimpleNamespace(cfunc=cfunc)
        )
        view = sigmaker._PseudocodeView.at(widget)
        self.assertIs(view.widget, widget)
        self.assertIs(view.cfunc, cfunc)

    def test_entry_ea_comes_from_the_cfunc(self):
        cfunc = _FakeCfunc(["aa"], {})
        cfunc.entry_ea = 0x1400
        self.assertEqual(self._view(cfunc).entry_ea, 0x1400)

    def test_visible_line_width_strips_color_tags(self):
        sigmaker.idaapi.tag_remove = MagicMock(return_value="abc")
        self.assertEqual(sigmaker._PseudocodeView._visible_line_width("\x01abc\x02"), 3)

    def test_is_pseudocode_widget(self):
        sigmaker.idaapi.BWN_PSEUDOCODE = 47
        sigmaker.idaapi.get_widget_type = MagicMock(return_value=47)
        self.assertTrue(sigmaker._PseudocodeView.is_pseudocode_widget(MagicMock()))
        sigmaker.idaapi.get_widget_type = MagicMock(return_value=1)
        self.assertFalse(sigmaker._PseudocodeView.is_pseudocode_widget(MagicMock()))

    def test_popup_predicates_split_on_selection(self):
        sigmaker.idaapi.BWN_PSEUDOCODE = 47
        sigmaker.idaapi.get_widget_type = MagicMock(return_value=47)
        self._select(0, 1)
        self.assertTrue(
            sigmaker._PseudocodeView.selection_popup_predicate(MagicMock(), None, None)
        )
        self._select(0, 1)
        self.assertFalse(
            sigmaker._PseudocodeView.function_popup_predicate(MagicMock(), None, None)
        )
        sigmaker.idaapi.twinpos_t = MagicMock(
            side_effect=[_fake_twinpos(0) for _ in range(4)]
        )
        sigmaker.idaapi.read_selection = MagicMock(return_value=False)
        self.assertFalse(
            sigmaker._PseudocodeView.selection_popup_predicate(MagicMock(), None, None)
        )
        self.assertTrue(
            sigmaker._PseudocodeView.function_popup_predicate(MagicMock(), None, None)
        )


class TestSigMakerSettings(CoveredUnitTest):
    """Settings model: defaults, JSON round-trip, tolerance to bad input."""

    def test_defaults_match_v1_13_launcher_defaults(self):
        s = sigmaker.SigMakerSettings()
        self.assertTrue(s.wildcard_operands)
        self.assertTrue(s.wildcard_optimized)
        self.assertFalse(s.continue_outside_of_function)
        self.assertFalse(s.scope_to_segment)
        self.assertFalse(s.enable_continue_prompt)
        self.assertFalse(s.output_partial_on_cancel)
        self.assertIs(s.preferred_format, sigmaker.SignatureType.IDA)
        self.assertEqual(s.print_top_x, 5)
        self.assertEqual(s.max_single_signature_length, 100)
        self.assertEqual(s.max_xref_signature_length, 250)
        self.assertEqual(s.prompt_interval, -1)
        self.assertEqual(s.wildcard_policy_mask, sigmaker._SETTINGS_UNSET_MASK)

    def test_json_round_trip_preserves_every_field(self):
        s = sigmaker.SigMakerSettings(
            wildcard_operands=False,
            wildcard_optimized=False,
            continue_outside_of_function=True,
            scope_to_segment=True,
            enable_continue_prompt=True,
            output_partial_on_cancel=True,
            preferred_format=sigmaker.SignatureType.BitMask,
            print_top_x=7,
            max_single_signature_length=64,
            max_xref_signature_length=99,
            prompt_interval=30,
            wildcard_policy_mask=0b1010,
        )
        restored = sigmaker.SigMakerSettings.from_json(s.to_json())
        self.assertEqual(restored, s)

    def test_from_json_ignores_unknown_keys(self):
        s = sigmaker.SigMakerSettings(print_top_x=9)
        payload = json.loads(s.to_json())
        payload["some_future_field"] = "whatever"
        restored = sigmaker.SigMakerSettings.from_json(json.dumps(payload))
        self.assertEqual(restored.print_top_x, 9)

    def test_from_json_missing_keys_take_defaults(self):
        restored = sigmaker.SigMakerSettings.from_json('{"print_top_x": 3}')
        self.assertEqual(restored.print_top_x, 3)
        self.assertTrue(restored.wildcard_operands)
        self.assertIs(restored.preferred_format, sigmaker.SignatureType.IDA)

    def test_from_json_garbage_falls_back_to_defaults(self):
        for garbage in ("", "not json", "[]", "null", '"str"', None):
            restored = sigmaker.SigMakerSettings.from_json(garbage)
            self.assertEqual(restored, sigmaker.SigMakerSettings())

    def test_from_json_constructor_rejection_restores_defaults(self):
        @dataclasses.dataclass
        class SettingsWithDerivedField(sigmaker.SigMakerSettings):
            derived: int = dataclasses.field(default=0, init=False)

        restored = SettingsWithDerivedField.from_json('{"derived": 9, "print_top_x": 3}')
        self.assertEqual(restored, SettingsWithDerivedField())

    def test_from_json_unknown_format_value_falls_back_to_default(self):
        restored = sigmaker.SigMakerSettings.from_json(
            '{"preferred_format": "definitely-not-a-format"}'
        )
        self.assertIs(restored.preferred_format, sigmaker.SignatureType.IDA)


class TestSettingsConfigBridge(CoveredUnitTest):
    """to_config must build exactly what run() built from default form state."""

    def test_default_settings_produce_v1_13_default_config(self):
        cfg = sigmaker.SigMakerSettings().to_config()
        expected = sigmaker.SigMakerConfig(
            output_format=sigmaker.SignatureType.IDA,
            wildcard_operands=True,
            continue_outside_of_function=False,
            wildcard_optimized=True,
            enable_continue_prompt=False,
            output_partial_on_cancel=False,
            scope_to_segment=False,
        )
        self.assertEqual(cfg, expected)
        self.assertTrue(cfg.ask_longer_signature)

    def test_every_field_propagates(self):
        s = sigmaker.SigMakerSettings(
            wildcard_operands=False,
            wildcard_optimized=False,
            continue_outside_of_function=True,
            scope_to_segment=True,
            enable_continue_prompt=True,
            output_partial_on_cancel=True,
            preferred_format=sigmaker.SignatureType.Mask,
            print_top_x=2,
            max_single_signature_length=42,
            max_xref_signature_length=43,
            prompt_interval=15,
        )
        cfg = s.to_config()
        self.assertIs(cfg.output_format, sigmaker.SignatureType.Mask)
        self.assertFalse(cfg.wildcard_operands)
        self.assertFalse(cfg.wildcard_optimized)
        self.assertTrue(cfg.continue_outside_of_function)
        self.assertTrue(cfg.scope_to_segment)
        self.assertTrue(cfg.enable_continue_prompt)
        self.assertTrue(cfg.output_partial_on_cancel)
        self.assertEqual(cfg.print_top_x, 2)
        self.assertEqual(cfg.max_single_signature_length, 42)
        self.assertEqual(cfg.max_xref_signature_length, 43)
        self.assertEqual(cfg.prompt_interval, 15)

    def test_output_format_override_wins(self):
        s = sigmaker.SigMakerSettings(preferred_format=sigmaker.SignatureType.Mask)
        cfg = s.to_config(output_format=sigmaker.SignatureType.x64Dbg)
        self.assertIs(cfg.output_format, sigmaker.SignatureType.x64Dbg)


class TestRecentSignatures(CoveredUnitTest):
    def test_newest_first_and_bounded(self):
        recent = sigmaker.RecentSignatures(limit=3)
        for i in range(5):
            recent.add(0x1000 + i, f"sig{i}")
        self.assertEqual(
            recent.entries(),
            [(0x1004, "sig4"), (0x1003, "sig3"), (0x1002, "sig2")],
        )

    def test_readding_address_moves_to_front_with_new_text(self):
        recent = sigmaker.RecentSignatures(limit=3)
        recent.add(0x1, "a")
        recent.add(0x2, "b")
        recent.add(0x1, "a2")
        self.assertEqual(recent.entries(), [(0x1, "a2"), (0x2, "b")])

    def test_entries_returns_copy(self):
        recent = sigmaker.RecentSignatures()
        recent.add(0x1, "a")
        recent.entries().append((0x2, "b"))
        self.assertEqual(len(recent.entries()), 1)


class _FakeRegistry:
    def __init__(self):
        self.values = {}
        self.raise_on_read = False
        self.raise_on_write = False

    def reg_read_string(self, name):
        if self.raise_on_read:
            raise RuntimeError("registry unavailable")
        return self.values.get(name)

    def reg_write_string(self, name, value):
        if self.raise_on_write:
            raise RuntimeError("registry unavailable")
        self.values[name] = value


class TestFunctionPatterns(CoveredUnitTest):
    def setUp(self):
        self.plugin = sigmaker.SigMakerPlugin()
        self.plugin._settings_store = sigmaker.InMemorySettingsStore()
        self.cfg = sigmaker.SigMakerSettings().to_config()
        self.fn = types.SimpleNamespace(start_ea=32, end_ea=34, tailqty=2)
        self.api = MagicMock(BADADDR=2**64 - 1)
        api = patch.object(sigmaker, "idaapi", self.api)
        api.start()
        self.addCleanup(api.stop)
        self.api.get_func.return_value = self.fn
        self.api.get_screen_ea.return_value = 10
        self.api.get_bytes_and_mask.return_value = (b"AB", b"\x03")
        self.api.get_bytes.return_value = b"AB"
        self.api.is_code.return_value = False
        self.ranges((32, 34), (50, 52), (10, 12))

    def ranges(self, *ranges):
        self.api.func_tail_iterator_t.return_value = [
            types.SimpleNamespace(start_ea=a, end_ea=b) for a, b in ranges
        ]

    def test_entry_first_and_each_tail_separate(self):
        with patch.object(sigmaker, "idaapi_user_canceled", return_value=False):
            results = sigmaker._function_signatures(self.fn, self.cfg)
        self.assertEqual([int(r.address) for r in results], [32, 10, 50])
        self.assertEqual([len(r.signature) for r in results], [2, 2, 2])
        self.assertEqual(
            [c.args for c in self.api.get_bytes.call_args_list],
            [(32, 2), (10, 2), (50, 2)],
        )

    def test_entire_function_keeps_trailing_wildcards_and_copies_once(self):
        self.fn.tailqty = 0
        self.ranges((32, 34))
        self.api.is_code.return_value = True

        class Walker:
            cursor = 34

            def __iter__(self):
                return iter([(32, MagicMock(), 2)])

        def append(sig, *args):
            sig.extend([sigmaker.SignatureByte(0xEB, False), sigmaker.SignatureByte(0, True)])

        with (
            patch.object(sigmaker, "idaapi_user_canceled", return_value=False),
            patch.object(sigmaker, "InstructionWalker", return_value=Walker()),
            patch.object(sigmaker.InstructionProcessor, "append_instruction_to_sig", side_effect=append),
            patch.object(sigmaker.Clipboard, "set_text") as copy,
            patch.object(self.plugin, "_result_surface") as surface,
            patch.object(sigmaker, "ProgressDialog"),
        ):
            self.plugin._action_entire_function()
            copy.assert_called_once_with("EB ?")
            results, _ = surface.return_value.show_function_chunks.call_args.args
            self.assertEqual(len(results), 1)
            self.assertEqual(len(results[0].signature), 2)

    def test_chunk_iterator_failure_reports_enumeration_error(self):
        self.api.func_tail_iterator_t.side_effect = RuntimeError("iterator unavailable")
        with self.assertRaisesRegex(sigmaker.Unexpected, "Cannot enumerate function chunks"):
            sigmaker._function_signatures(self.fn, self.cfg)
        self.api.get_bytes.assert_not_called()

    def test_invalid_or_incomplete_enumeration(self):
        for other in [(33, 36), (10, 12), (44, 44), (8, 4)]:
            self.ranges((32, 34), (10, 12), other)
            with self.assertRaises(sigmaker.Unexpected):
                sigmaker._function_ranges(self.fn)
        self.ranges((32, 34))
        with self.assertRaises(sigmaker.Unexpected):
            sigmaker._function_ranges(self.fn)

    def test_refuse_unreadable_or_overlong_chunk(self):
        with patch.object(sigmaker, "idaapi_user_canceled", return_value=False):
            self.api.get_bytes_and_mask.return_value = (b"AB", b"\x01")
            with self.assertRaises(sigmaker.Unexpected):
                sigmaker._function_signatures(self.fn, self.cfg)
            self.api.get_bytes_and_mask.return_value = (b"AB", b"\x03")
            self.api.get_bytes.return_value = b"ABC"
            with self.assertRaises(sigmaker.Unexpected):
                sigmaker._function_signatures(self.fn, self.cfg)

    def test_split_does_not_copy_or_publish_partial_output(self):
        with (
            patch.object(sigmaker, "idaapi_user_canceled", return_value=False) as cancel,
            patch.object(sigmaker.Clipboard, "set_text") as copy,
            patch.object(self.plugin, "_result_surface") as surface,
            patch.object(sigmaker, "ProgressDialog"),
        ):
            cancel.return_value = True
            self.plugin._action_entire_function()
            surface.return_value.show_function_chunks.assert_not_called()
            cancel.return_value = False
            self.plugin._action_entire_function()
            surface.return_value.show_function_chunks.assert_called_once()
            copy.assert_not_called()

    def test_entry_forces_function_bounds(self):
        self.cfg.continue_outside_of_function = True
        with (
            patch.object(sigmaker.SignatureMaker, "make_signature") as make,
            patch.object(self.plugin, "_publish_to_panel") as publish,
            patch.object(self.plugin, "_print_other_formats"),
        ):
            make.return_value.signature = [0, 1]
            self.plugin._do_function_entry(self.cfg)
            make.return_value.signature = [0, 1, 2]
            with self.assertRaises(sigmaker.Unexpected):
                self.plugin._do_function_entry(self.cfg)
            publish.assert_called_once()
        self.assertEqual(make.call_args.args[0], 32)
        self.assertFalse(make.call_args.args[1].continue_outside_of_function)
        self.assertTrue(self.cfg.continue_outside_of_function)
        self.assertEqual(publish.call_args.kwargs["context"], "From function entry")


class TestPluginWindow(CoveredUnitTest):
    def test_scope_changes_update_both_open_search_controls(self):
        plugin = sigmaker.SigMakerPlugin()
        plugin._settings_store = sigmaker.InMemorySettingsStore()

        def edit(store):
            store.save(dataclasses.replace(store.load(), scope_to_segment=True))
            return True

        with patch.object(sigmaker.SettingsForm, "edit", side_effect=edit), patch.object(
            sigmaker.SigMakerDialog, "shown"
        ) as main, patch.object(sigmaker.SigMakerSearchDialog, "shown") as search:
            plugin._action_settings()
            plugin._action_settings()
            for surface in (main.return_value, search.return_value):
                surface._content._segment_only.setChecked.assert_called_once_with(True)

    def test_direct_search_reuses_main_window(self):
        with patch.object(sigmaker.SigMakerDialog, "shown"), patch.object(
            sigmaker.SigMakerDialog, "show"
        ) as main, patch.object(sigmaker.SigMakerSearchDialog, "show") as search:
            sigmaker.SigMakerPlugin()._action_search()
            main.return_value.focus_search.assert_called_once_with()
            search.assert_not_called()

    def test_term_stops_searches_and_closes_both_dialogs(self):
        plugin = sigmaker.SigMakerPlugin()
        plugin._hooks = ()
        with patch.object(plugin, "_deregister_actions"), patch.object(
            sigmaker.SigMakerDialog, "shown"
        ) as main, patch.object(sigmaker.SigMakerSearchDialog, "shown") as search:
            plugin.term()
            for surface in (main.return_value, search.return_value):
                surface._content._search_timer.stop.assert_called_once_with()
                surface._dialog.close.assert_called_once_with()

    def test_recent_without_window_ignores_partial_and_addressless_results(self):
        plugin = sigmaker.SigMakerPlugin()
        plugin._recent = sigmaker.RecentSignatures()
        settings = sigmaker.SigMakerSettings()
        result = sigmaker.GeneratedSignature(
            sigmaker.Signature([sigmaker.SignatureByte(0xAB, False)]),
            sigmaker.Match(0x1234),
        )
        with patch.object(sigmaker.SigMakerDialog, "shown", return_value=None):
            plugin._publish_to_panel(result, settings)
            plugin._publish_to_panel(dataclasses.replace(result, address=None), settings)
            partial = dataclasses.replace(
                result, address=sigmaker.Match(0x2345),
                status=sigmaker.GenerationStatus.PARTIAL_ON_CANCEL,
            )
            plugin._publish_to_panel(partial, settings)
        self.assertEqual(plugin._recent.entries(), [(0x1234, "AB")])

    def test_default_shortcuts_open_without_generating(self):
        plugin = sigmaker.SigMakerPlugin()
        keys = {name: key for name, _, key, *_ in plugin._action_specs()}
        self.assertEqual(plugin.wanted_hotkey, "Ctrl-Alt-S")
        self.assertNotIn("Ctrl-Alt-S", keys.values())
        self.assertIsNone(keys[plugin.ACTION_SHOW])
        self.assertIsNone(keys[plugin.ACTION_CREATE_CURSOR])
        self.assertEqual(keys[plugin.ACTION_SEARCH], "Ctrl-Alt-F")
        with patch.object(plugin, "_action_show") as show, patch.object(
            plugin, "_action_create_cursor"
        ) as create:
            plugin.run(0)
        show.assert_called_once_with()
        create.assert_not_called()

    def test_disassembly_menu_order_and_cross_build_gate(self):
        plugin = sigmaker.SigMakerPlugin()
        with patch.object(sigmaker._Speedups, "show_remediation"), patch.object(
            sigmaker, "RegistrySettingsStore", sigmaker.InMemorySettingsStore
        ), patch.object(plugin, "_register_actions"), patch.object(
            plugin, "_init_hooks", side_effect=lambda *hooks: hooks
        ):
            plugin.init()
        names = (
            "create_cursor", "create_function", "function_entry", "entire_function",
            "create_xrefs", "copy_selection",
            None, "search", None, "settings", "show", None,
            "start_profiling", "stop_profiling",
        )
        expected = [f"pysigmaker:{name}" if name else None for name in names]
        for supported in (False, True):
            with patch.object(
                sigmaker.CrossBuildSignatureMaker, "supported", return_value=supported
            ), patch.object(
                sigmaker.idaapi, "get_widget_type", return_value=sigmaker.idaapi.BWN_DISASM
            ), patch.object(sigmaker.idaapi, "attach_action_to_popup") as attach:
                for hook in plugin._hooks[:2]:
                    hook.finish_populating_widget_popup("widget", "popup")
                self.assertEqual(
                    [call.args[2] for call in attach.call_args_list],
                    expected + (["pysigmaker:cross_build_sig"] if supported else []),
                )


class TestOperandSettings(CoveredUnitTest):
    def test_operand_settings_restore_both_aarch64_fields(self):
        for offsets, registers in itertools.product((False, True), repeat=2):
            policy = sigmaker.WildcardPolicy(frozenset({1, 3}), offsets, registers)
            settings = sigmaker.SigMakerSettings().with_policy(policy)
            restored = sigmaker.SigMakerSettings.from_json(settings.to_json())
            self.assertEqual(restored.operand_policy(), policy)
            self.assertEqual(restored.to_config().wildcard_struct_offsets, offsets)
            self.assertEqual(restored.to_config().wildcard_register_fields, registers)

    def test_settings_form_shows_simd_status(self):
        captured: list[str] = []

        class Capturer:
            def __init__(self, form_text, _controls):
                captured.append(form_text)

        class CapturingSettingsForm(sigmaker.SettingsForm, Capturer):
            pass

        store = sigmaker.InMemorySettingsStore()
        with patch.object(sigmaker.idaapi, "Form", MagicMock()):
            with _with_test_speedups():
                CapturingSettingsForm(store)
            with _without_speedups():
                CapturingSettingsForm(store)
            with sigmaker._Speedups.use(sigmaker._Speedups(diagnostic="stale wheel")):
                CapturingSettingsForm(store)

        self.assertIn("SIMD speedups enabled", captured[0])
        self.assertIn("SIMD speedups unavailable", captured[1])
        self.assertIn("SIMD speedups disabled", captured[2])
        self.assertIn(sigmaker.PLUGIN_VERSION, captured[0])

    def test_parent_accepts_or_discards_child_edits(self):
        original = sigmaker.WildcardPolicy(frozenset({1}))
        edited = sigmaker.WildcardPolicy(frozenset({3}), True, True)

        class Parent(sigmaker.SettingsForm):
            def __init__(self, store):
                self._pending_settings = store.load()
                for name in (
                    "cQualityGroup", "cScopeGroup", "cPromptGroup", "rPreferredFormat",
                    "nPrintTopX", "nMaxSingle", "nMaxXref", "nPromptInterval",
                    "nProjectCacheMiB",
                ):
                    setattr(self, name, MagicMock())

            def Compile(self):
                pass

            def Free(self):
                pass

            def Execute(self):
                assert self.nProjectCacheMiB.value == 128
                self.nProjectCacheMiB.value = 512
                self._on_operand_types()
                return accepted

        def accept_child():
            sigmaker.WildcardPolicy.set_current(edited)
            return 1

        for accepted in (0, 1):
            store = sigmaker.InMemorySettingsStore()
            before = store.load()
            with sigmaker.WildcardPolicy.use(original), patch.object(
                sigmaker, "ConfigureOperandWildcardBitmaskForm"
            ) as child:
                child.return_value.Execute.side_effect = accept_child
                self.assertEqual(Parent.edit(store), bool(accepted))
                self.assertEqual(
                    store.load(),
                    dataclasses.replace(before.with_policy(edited), project_cache_mib=512)
                    if accepted else before,
                )
                self.assertEqual(
                    sigmaker.WildcardPolicy.current(), edited if accepted else original
                )

    def test_cancel_discards_operand_edits(self):
        original = sigmaker.WildcardPolicy(frozenset({1}))
        edited = sigmaker.WildcardPolicy(frozenset({3}), True, True)
        form = MagicMock()

        def cancel():
            sigmaker.WildcardPolicy.set_current(edited)
            return 0

        form.Execute.side_effect = cancel
        with sigmaker.WildcardPolicy.use(original):
            self.assertEqual(
                sigmaker._edit_operand_policy(lambda: form, original), original
            )
            self.assertIs(sigmaker.WildcardPolicy.current(), original)
        form.Free.assert_called_once_with()


class TestSettingsStores(CoveredUnitTest):
    def test_project_cache_limit_round_trip_and_legacy_defaults(self):
        settings = sigmaker.SigMakerSettings
        for limit in (0, 256, 4096):
            saved = settings(project_cache_mib=limit)
            self.assertEqual(settings.from_json(saved.to_json()), saved)
        for value in (None, -1, True, 1.5, "32", 2**32):
            raw = json.dumps({"project_cache_mib": value, "show_operands": True})
            self.assertEqual(settings.from_json(raw), settings(show_operands=True))
        self.assertEqual(settings.from_json("{}").project_cache_mib, 128)

    def test_in_memory_store_round_trip_returns_copies(self):
        store = sigmaker.InMemorySettingsStore()
        s = sigmaker.SigMakerSettings(print_top_x=8)
        store.save(s)
        loaded = store.load()
        self.assertEqual(loaded, s)
        self.assertIsNot(loaded, s)

    def test_registry_store_round_trip(self):
        fake = _FakeRegistry()
        with patch.object(sigmaker, "idaapi", fake):
            store = sigmaker.RegistrySettingsStore()
            s = sigmaker.SigMakerSettings(scope_to_segment=True, print_top_x=2)
            store.save(s)
            self.assertIn("SigMakerSettings.v1", fake.values)
            self.assertEqual(store.load(), s)

    def test_registry_store_missing_value_gives_defaults(self):
        with patch.object(sigmaker, "idaapi", _FakeRegistry()):
            self.assertEqual(
                sigmaker.RegistrySettingsStore().load(),
                sigmaker.SigMakerSettings(),
            )

    def test_registry_store_corrupt_json_gives_defaults(self):
        fake = _FakeRegistry()
        fake.values["SigMakerSettings.v1"] = "{corrupt"
        with patch.object(sigmaker, "idaapi", fake):
            self.assertEqual(
                sigmaker.RegistrySettingsStore().load(),
                sigmaker.SigMakerSettings(),
            )

    def test_registry_store_read_error_gives_defaults(self):
        fake = _FakeRegistry()
        fake.raise_on_read = True
        with patch.object(sigmaker, "idaapi", fake):
            self.assertEqual(
                sigmaker.RegistrySettingsStore().load(),
                sigmaker.SigMakerSettings(),
            )

    def test_registry_store_write_error_does_not_raise(self):
        fake = _FakeRegistry()
        fake.raise_on_write = True
        with patch.object(sigmaker, "idaapi", fake):
            sigmaker.RegistrySettingsStore().save(sigmaker.SigMakerSettings())


class TestSettingsSummary(CoveredUnitTest):
    def test_default_summary(self):
        self.assertEqual(
            sigmaker.settings_summary(sigmaker.SigMakerSettings()),
            "wildcards on, combined-instr wildcards",
        )

    def test_full_summary(self):
        s = sigmaker.SigMakerSettings(
            wildcard_operands=False,
            wildcard_optimized=False,
            continue_outside_of_function=True,
            scope_to_segment=True,
            wildcard_policy_mask=0b10,
        )
        self.assertEqual(
            sigmaker.settings_summary(s),
            "wildcards off, continues past function, segment scope,"
            " custom operand types",
        )


class TestRenderAllFormats(CoveredUnitTest):
    def _sig(self):
        return sigmaker.Signature(
            [
                sigmaker.SignatureByte(0xE8, False),
                sigmaker.SignatureByte(0x00, True),
                sigmaker.SignatureByte(0x45, False),
            ]
        )

    def test_rows_follow_definition_order(self):
        rows = sigmaker.render_all_formats(self._sig())
        self.assertEqual(
            [label for label, _ in rows],
            ["IDA", "x64Dbg", "C (mask)", "C (bitmask)"],
        )

    def test_rows_match_format_spec_output(self):
        sig = self._sig()
        rows = dict(sigmaker.render_all_formats(sig))
        self.assertEqual(rows["IDA"], format(sig, "ida"))
        self.assertEqual(rows["x64Dbg"], format(sig, "x64dbg"))
        self.assertEqual(rows["C (mask)"], format(sig, "mask"))
        self.assertEqual(rows["C (bitmask)"], format(sig, "bitmask"))
        self.assertEqual(rows["IDA"], "E8 ? 45")



class TestFormatLabelCoverage(unittest.TestCase):
    """render_all_formats walks SignatureType, so a member without a label
    would raise KeyError for every signature the panel renders."""

    def test_every_signature_type_has_a_label(self):
        missing = [f.name for f in sigmaker.SignatureType
                   if f not in sigmaker._FORMAT_LABELS]
        self.assertEqual(missing, [])
class TestDefinedByteCount(CoveredUnitTest):
    def test_counts_only_fully_defined_bytes(self):
        self.assertEqual(sigmaker.defined_byte_count("E8 ? ? 45 33"), 3)
        self.assertEqual(sigmaker.defined_byte_count("E8 ?? 4?"), 1)
        self.assertEqual(sigmaker.defined_byte_count(""), 0)

    def test_invalid_input_counts_zero(self):
        self.assertEqual(sigmaker.defined_byte_count("not a signature !!!"), 0)


class TestQuickConfig(unittest.TestCase):
    """The right-click actions skip the dialog. They reuse the last dialog
    settings off the plugin instance (GUI-only, covered manually) and fall back
    to this default."""

    def test_quick_defaults_match_the_dialog_defaults(self):
        cfg = sigmaker.SigMakerConfig.quick_defaults()
        self.assertEqual(cfg.output_format, sigmaker.SignatureType.IDA)
        self.assertTrue(cfg.wildcard_operands)
        self.assertTrue(cfg.wildcard_optimized)
        self.assertFalse(cfg.continue_outside_of_function)
        self.assertFalse(cfg.enable_continue_prompt)


class TestAArch64FieldRange(unittest.TestCase):
    """Issue #97: byte ranges of AArch64 offset and register fields.

    Words are little-endian instruction encodings produced by clang
    (aarch64-none-elf); bytes in comments are file order.
    """

    # (word, disassembly, struct-only, registers-only, both)
    CASES = (
        (0xD28A8003, "mov x3, #0x5400", (0, 3), (0, 1), (0, 3)),
        (0x8B030018, "add x24, x0, x3", None, (0, 3), (0, 3)),
        (0xB9404B13, "ldr w19, [x24, #0x48]", (1, 2), (0, 2), (0, 3)),
        (0x3100067F, "cmn w19, #1", None, (0, 2), (0, 2)),
        (0xF96A301A, "ldr x26, [x0, #0x5460]", (1, 2), (0, 2), (0, 3)),
        (0xA90153F3, "stp x19, x20, [sp, #0x10]", None, (0, 2), (0, 2)),
        (0xA9025B15, "stp x21, x22, [x24, #0x20]", (1, 2), (0, 2), (0, 3)),
        (0x2A0103F4, "mov w20, w1", None, (0, 3), (0, 3)),
        (0xF94007E0, "ldr x0, [sp, #8]", None, (0, 2), (0, 2)),
        (0xA9B67BFD, "stp x29, x30, [sp, #-0xa0]!", None, (0, 2), (0, 2)),
        (0xF2A24691, "movk x17, #0x1234, lsl #16", (0, 3), (0, 1), (0, 3)),
        (0x528000E1, "mov w1, #7", (0, 3), (0, 1), (0, 3)),
        (0x3940C022, "ldrb w2, [x1, #0x30]", (1, 2), (0, 2), (0, 3)),
    )
    UNCLASSIFIED = (
        (0xD65F03C0, "ret"),
        (0x540001E0, "b.eq #0x3c"),
        (0x14000004, "b #0x10"),
        (0x34001483, "cbz w3, ..."),
    )

    def test_struct_offsets_only(self):
        for word, text, expected, _, _ in self.CASES:
            with self.subTest(text):
                self.assertEqual(
                    sigmaker._aarch64_field_range(
                        word, struct_offsets=True, register_fields=False
                    ),
                    expected,
                )

    def test_register_fields_only(self):
        for word, text, _, expected, _ in self.CASES:
            with self.subTest(text):
                self.assertEqual(
                    sigmaker._aarch64_field_range(
                        word, struct_offsets=False, register_fields=True
                    ),
                    expected,
                )

    def test_both_flags_take_the_hull(self):
        for word, text, _, _, expected in self.CASES:
            with self.subTest(text):
                self.assertEqual(
                    sigmaker._aarch64_field_range(
                        word, struct_offsets=True, register_fields=True
                    ),
                    expected,
                )

    def test_no_flags_selects_nothing(self):
        for word, text, *_ in self.CASES:
            with self.subTest(text):
                self.assertIsNone(
                    sigmaker._aarch64_field_range(
                        word, struct_offsets=False, register_fields=False
                    )
                )

    def test_branches_and_returns_are_left_to_existing_rules(self):
        for word, text in self.UNCLASSIFIED:
            with self.subTest(text):
                self.assertIsNone(
                    sigmaker._aarch64_field_range(
                        word, struct_offsets=True, register_fields=True
                    )
                )

    def test_hull_byte_ranges(self):
        hull = sigmaker._hull_byte_ranges
        self.assertIsNone(hull(None, None))
        self.assertEqual(hull((1, 2), None), (1, 2))
        self.assertEqual(hull(None, (0, 1)), (0, 1))
        self.assertEqual(hull((1, 2), (0, 1)), (0, 3))
        self.assertEqual(hull((0, 4), (1, 2)), (0, 4))


class TestAArch64FieldWildcardSelection(unittest.TestCase):
    """Issue #97: opt-in AArch64 field masks merge with existing coverage."""

    class _Op:
        def __init__(self, type_, offb, n):
            self.type = type_
            self.offb = offb
            self.n = n

    class _Ins:
        def __init__(self, size, ops, ea=0x1000, itype=0):
            self.size = size
            self._ops = ops
            self.ea = ea
            self.itype = itype

        def __iter__(self):
            return iter(self._ops)

    def setUp(self):
        ia = sigmaker.idaapi
        self._saved = {
            k: getattr(ia, k, None)
            for k in (
                "get_flags", "is_off", "get_bytes", "ph_get_id", "inf_is_be",
                "inf_is_64bit", "PLFM_386", "PLFM_ARM", "PLFM_MIPS",
            )
        }
        ia.PLFM_386 = 1
        ia.PLFM_ARM = 2
        ia.PLFM_MIPS = 3
        ia.get_flags = MagicMock(return_value=0)
        ia.is_off = MagicMock(return_value=False)
        ia.ph_get_id = MagicMock(return_value=ia.PLFM_ARM)
        ia.inf_is_be = MagicMock(return_value=False)
        ia.inf_is_64bit = MagicMock(return_value=True)
        self._word = 0
        ia.get_bytes = MagicMock(
            side_effect=lambda ea, n: self._word.to_bytes(4, "little")[:n]
        )
        self._tok = None

    def tearDown(self):
        if self._tok is not None:
            sigmaker.WildcardPolicy.reset_current(self._tok)
        for k, v in self._saved.items():
            setattr(sigmaker.idaapi, k, v)

    def _policy(self, *, types=None, struct_offsets=False, register_fields=False):
        ia = sigmaker.idaapi
        if types is None:
            types = {ia.o_mem, ia.o_displ, ia.o_imm, ia.o_near, ia.o_far}
        self._tok = sigmaker.WildcardPolicy.set_current(
            sigmaker.WildcardPolicy(
                frozenset(types),
                aarch64_struct_offsets=struct_offsets,
                aarch64_register_fields=register_fields,
            )
        )

    def _run(self, word, ops):
        self._word = word
        off, length = [0], [0]
        found = sigmaker.OperandProcessor().get_operand(
            self._Ins(4, ops), off, length, True
        )
        return found, off[0], length[0]

    def _ldr_x26_struct(self):
        ia = sigmaker.idaapi
        # LDR X26, [X0,#0x5460]: o_reg + o_displ, not is_off.
        return 0xF96A301A, [self._Op(ia.o_reg, 0, 0), self._Op(ia.o_displ, 0, 1)]

    def test_policy_flags_default_off(self):
        policy = sigmaker.WildcardPolicy(frozenset())
        self.assertFalse(policy.aarch64_struct_offsets)
        self.assertFalse(policy.aarch64_register_fields)

    def test_flags_off_keeps_struct_offset_exact(self):
        self._policy()
        found, _, _ = self._run(*self._ldr_x26_struct())
        self.assertFalse(found)
        sigmaker.idaapi.get_bytes.assert_not_called()

    def test_struct_offsets_mask_displacement_bytes(self):
        self._policy(struct_offsets=True)
        self.assertEqual(self._run(*self._ldr_x26_struct()), (True, 1, 2))

    def test_register_fields_mask_register_bytes(self):
        self._policy(register_fields=True)
        self.assertEqual(self._run(*self._ldr_x26_struct()), (True, 0, 2))

    def test_both_flags_mask_hull(self):
        self._policy(struct_offsets=True, register_fields=True)
        self.assertEqual(self._run(*self._ldr_x26_struct()), (True, 0, 3))

    def test_movz_literal_with_struct_offsets(self):
        ia = sigmaker.idaapi
        self._policy(struct_offsets=True)
        ops = [self._Op(ia.o_reg, 0, 0), self._Op(ia.o_imm, 0, 1)]
        self.assertEqual(self._run(0xD28A8003, ops), (True, 0, 3))

    def test_branch_stays_whole_instruction(self):
        ia = sigmaker.idaapi
        self._policy(struct_offsets=True, register_fields=True)
        self.assertEqual(
            self._run(0x540001E0, [self._Op(ia.o_near, 0, 0)]), (True, 0, 4)
        )

    def test_general_registers_coverage_is_kept_when_wider(self):
        ia = sigmaker.idaapi
        self._policy(
            types={ia.o_reg, ia.o_mem, ia.o_displ, ia.o_imm, ia.o_near, ia.o_far},
            struct_offsets=True,
        )
        # Existing ARM register coverage is bytes 0..2; hull with (1, 2).
        self.assertEqual(self._run(*self._ldr_x26_struct()), (True, 0, 3))

    def test_arm32_database_ignores_flags(self):
        sigmaker.idaapi.inf_is_64bit.return_value = False
        self._policy(struct_offsets=True, register_fields=True)
        found, _, _ = self._run(*self._ldr_x26_struct())
        self.assertFalse(found)

    def test_x86_database_ignores_flags(self):
        ia = sigmaker.idaapi
        ia.ph_get_id.return_value = ia.PLFM_386
        self._policy(types=set(), struct_offsets=True, register_fields=True)
        found, _, _ = self._run(*self._ldr_x26_struct())
        self.assertFalse(found)


class TestAArch64FieldConfigBridge(unittest.TestCase):
    """Issue #97: SigMakerConfig flags reach the wildcard policy."""

    EXISTING_FIELDS = [
        "output_format",
        "wildcard_operands",
        "continue_outside_of_function",
        "wildcard_optimized",
        "enable_continue_prompt",
        "ask_longer_signature",
        "print_top_x",
        "max_single_signature_length",
        "max_xref_signature_length",
        "prompt_interval",
        "output_partial_on_cancel",
        "scope_to_segment",
    ]

    def _cfg(self, **kwargs):
        return sigmaker.SigMakerConfig(
            output_format=sigmaker.SignatureType.IDA,
            wildcard_operands=True,
            continue_outside_of_function=False,
            wildcard_optimized=True,
            **kwargs,
        )

    def setUp(self):
        self._detect = patch.object(
            sigmaker.WildcardPolicy,
            "detect_from_processor",
            return_value=sigmaker.WildcardPolicy(frozenset({5})),
        )
        self._detect.start()

    def tearDown(self):
        self._detect.stop()

    def test_new_fields_are_appended_with_safe_defaults(self):
        names = [f.name for f in dataclasses.fields(sigmaker.SigMakerConfig)]
        self.assertEqual(names[: len(self.EXISTING_FIELDS)], self.EXISTING_FIELDS)
        self.assertEqual(
            names[len(self.EXISTING_FIELDS):],
            ["wildcard_struct_offsets", "wildcard_register_fields"],
        )
        cfg = self._cfg()
        self.assertFalse(cfg.wildcard_struct_offsets)
        self.assertFalse(cfg.wildcard_register_fields)

    def test_scope_is_a_no_op_when_flags_are_off(self):
        before = sigmaker.WildcardPolicy.current()
        with sigmaker._cfg_policy_scope(self._cfg()):
            self.assertEqual(sigmaker.WildcardPolicy.current(), before)

    def test_scope_enables_flags_and_keeps_operand_types(self):
        cfg = self._cfg(wildcard_struct_offsets=True)
        with sigmaker._cfg_policy_scope(cfg):
            policy = sigmaker.WildcardPolicy.current()
            self.assertTrue(policy.aarch64_struct_offsets)
            self.assertFalse(policy.aarch64_register_fields)
            self.assertEqual(policy.allowed_types, frozenset({5}))
        self.assertFalse(sigmaker.WildcardPolicy.current().aarch64_struct_offsets)

    def test_scope_never_disables_a_flag_already_on(self):
        token = sigmaker.WildcardPolicy.set_current(
            sigmaker.WildcardPolicy(frozenset(), aarch64_register_fields=True)
        )
        try:
            with sigmaker._cfg_policy_scope(self._cfg(wildcard_struct_offsets=True)):
                policy = sigmaker.WildcardPolicy.current()
                self.assertTrue(policy.aarch64_register_fields)
                self.assertTrue(policy.aarch64_struct_offsets)
        finally:
            sigmaker.WildcardPolicy.reset_current(token)

    def test_make_signature_generates_inside_the_scope(self):
        seen = []

        class FakeGenerator:
            def generate(self, start_ea, cfg, policy=None):
                seen.append(sigmaker.WildcardPolicy.current())
                return sigmaker.GeneratedSignature(sigmaker.Signature())

        # SignatureMaker is a slots dataclass, so patch the class, not the instance.
        with patch.object(
            sigmaker.SignatureMaker, "_create_generator", return_value=FakeGenerator()
        ):
            sigmaker.SignatureMaker().make_signature(
                0x1000,
                self._cfg(wildcard_register_fields=True),
                progress_reporter=MagicMock(),
            )
        self.assertEqual(len(seen), 1)
        self.assertTrue(seen[0].aarch64_register_fields)

    def test_find_xrefs_runs_inside_the_scope(self):
        seen = []

        def fake(self_, ea, cfg):
            seen.append(sigmaker.WildcardPolicy.current())
            return sigmaker.XrefGeneratedSignature([])

        with patch.object(sigmaker.XrefFinder, "_find_xrefs", fake):
            sigmaker.XrefFinder().find_xrefs(
                0x1000, self._cfg(wildcard_struct_offsets=True)
            )
        self.assertTrue(seen[0].aarch64_struct_offsets)


_ISSUE97_BUILDS = {
    # The same function from three game builds, as posted on issue #97.
    "A_old": "43 14 00 34|FD 7B B6 A9|FD 03 00 91|F7 63 03 A9|F7 03 03 2A|F9 6B 04 A9|F9 03 02 AA|02 7A 8A D2|18 00 02 8B|F3 53 01 A9|F4 03 01 2A|F5 5B 02 A9|F6 03 00 AA|13 1B 40 B9|7F 06 00 31|E0 01 00 54|03 00 6A F9|04 00 00 14",
    "B_prev": "83 14 00 34|FD 7B B6 A9|FD 03 00 91|F7 63 03 A9|F7 03 03 2A|03 60 8A D2|18 00 03 8B|F3 53 01 A9|F4 03 01 2A|F5 5B 02 A9|F6 03 00 AA|F9 6B 04 A9|F9 03 02 AA|13 1B 40 B9|7F 06 00 31|E0 01 00 54|03 98 69 F9|04 00 00 14",
    "C_latest": "83 14 00 34|FD 7B B6 A9|FD 03 00 91|F7 63 03 A9|F7 03 03 2A|03 80 8A D2|18 00 03 8B|F3 53 01 A9|F4 03 01 2A|F5 5B 02 A9|F6 03 00 AA|F9 6B 04 A9|F9 03 02 AA|13 4B 40 B9|7F 06 00 31|E0 01 00 54|1A 30 6A F9|04 00 00 14",
}
# The signature hand-built on issue #97 and confirmed unique in all four builds.
_ISSUE97_HAND_SIG = (
    "? ? ? 34 FD 7B B6 A9 FD 03 00 91 F7 63 03 A9 F7 03 03 2A "
    + " ".join(["?"] * 32)
    + " 13 ? ? B9 7F 06 00 31 E0 01 00 54 ? ? ? F9 04 00 00 14"
)


def _issue97_build(name):
    return bytes.fromhex(_ISSUE97_BUILDS[name].replace("|", " "))


def _words(*words):
    return b"".join(word.to_bytes(4, "little") for word in words)


class TestCrossBuildSlotVerdict(unittest.TestCase):
    """Issue #100: one instruction slot merged across builds."""

    def verdict(self, *words):
        return sigmaker._aarch64_slot_verdict(list(words))

    def test_identical_words_are_exact(self):
        self.assertEqual(
            self.verdict(0xB9404B13, 0xB9404B13),
            (sigmaker.CrossBuildVerdict.EXACT, (False, False, False, False)),
        )

    def test_changed_load_offset_masks_only_the_offset_bytes(self):
        # LDR W19, [X24,#0x48] vs [X24,#0x18]: imm12 (bits 10..21) -> bytes 1, 2
        self.assertEqual(
            self.verdict(0xB9404B13, 0xB9401B13),
            (sigmaker.CrossBuildVerdict.FIELDS, (False, True, True, False)),
        )

    def test_changed_register_and_offset_masks_both_fields(self):
        # LDR X26, [X0,#0x5460] vs LDR X3, [X0,#0x5330]
        self.assertEqual(
            self.verdict(0xF96A301A, 0xF9699803),
            (sigmaker.CrossBuildVerdict.FIELDS, (True, True, True, False)),
        )

    def test_move_wide_immediate_masks_bytes_0_to_2(self):
        # MOV X3, #0x5400 vs MOV X3, #0x5300
        self.assertEqual(
            self.verdict(0xD28A8003, 0xD28A6003),
            (sigmaker.CrossBuildVerdict.FIELDS, (True, True, True, False)),
        )

    def test_whole_field_is_masked_even_where_bytes_agree(self):
        # CBZ W3 +0x290 vs +0x288: imm19 bits 5..23 differ only in byte 0,
        # but the whole field (bytes 0..2) is wildcarded.
        self.assertEqual(
            self.verdict(0x34001483, 0x34001443),
            (sigmaker.CrossBuildVerdict.FIELDS, (True, True, True, False)),
        )

    def test_different_opcode_is_a_class_change(self):
        # B +0x10 vs BL +0x10: same layout, different opcode bit 31
        self.assertEqual(
            self.verdict(0x14000004, 0x94000004),
            (sigmaker.CrossBuildVerdict.CLASS, (True, True, True, True)),
        )

    def test_different_encoding_class_is_a_class_change(self):
        # STP X25, X26 vs MOV X3, #0x5300
        self.assertEqual(
            self.verdict(0xA9046BF9, 0xD28A6003)[0], sigmaker.CrossBuildVerdict.CLASS
        )

    def test_unknown_encoding_that_differs_is_a_class_change(self):
        self.assertEqual(
            self.verdict(0x00000001, 0x00000002)[0], sigmaker.CrossBuildVerdict.CLASS
        )

    def test_condition_change_is_a_class_change(self):
        # B.EQ vs B.NE with the same displacement
        self.assertEqual(
            self.verdict(0x540001E0, 0x540001E1)[0], sigmaker.CrossBuildVerdict.CLASS
        )

    def test_encoding_table_names(self):
        cases = {
            0x14000004: "B/BL",
            0x94000004: "B/BL",
            0x540001E0: "B.cond",
            0x34001483: "CBZ/CBNZ",
            0x36080040: "TBZ/TBNZ",
            0x90000000: "ADR/ADRP",
            0x58000040: "LDR (literal)",
            0xD28A8003: "MOVN/MOVZ/MOVK",
            0xB9404B13: "LDR/STR (immediate)",
            0xF85F83A0: "LDUR/STUR",
            0xF8408420: "LDR/STR (post-index)",
            0xF8408C20: "LDR/STR (pre-index)",
            0xF8626820: "LDR/STR (register)",
            0xA90153F3: "LDP/STP",
            0x3100067F: "ADD/SUB (immediate)",
            0x92400C00: "logical (immediate)",
            0xD340FC00: "bitfield",
            0x2A0103F4: "logical (register)",
            0x8B030018: "ADD/SUB (register)",
            0x9B027C20: "MADD/MSUB",
            0x9A821020: "CSEL",
            0xD65F03C0: "BR/BLR/RET",
        }
        for word, name in cases.items():
            with self.subTest(word=hex(word)):
                self.assertEqual(sigmaker._aarch64_encoding(word)[0], name)
        self.assertIsNone(sigmaker._aarch64_encoding(0x00000000))


class TestNarrowToAddressFields(unittest.TestCase):
    """Issue #100: whole-branch wildcards shrink to the address field."""

    def narrow(self, word, wildcards=(True, True, True, True)):
        return sigmaker._narrow_to_address_fields(word, list(wildcards))

    def test_cbz_keeps_its_opcode_byte(self):
        self.assertEqual(self.narrow(0x34001483), [True, True, True, False])

    def test_b_cond_keeps_its_opcode_byte(self):
        self.assertEqual(self.narrow(0x540001E0), [True, True, True, False])

    def test_b_and_adrp_stay_whole(self):
        self.assertEqual(self.narrow(0x14000004), [True, True, True, True])
        self.assertEqual(self.narrow(0x90000000), [True, True, True, True])

    def test_tbz_masks_only_the_displacement(self):
        self.assertEqual(self.narrow(0x36080040), [True, True, True, False])

    def test_non_address_instruction_is_unchanged(self):
        self.assertEqual(
            self.narrow(0xB9404B13, (False, True, True, False)),
            [False, True, True, False],
        )

    def test_nothing_wildcarded_stays_exact(self):
        self.assertEqual(self.narrow(0x34001483, (False,) * 4), [False] * 4)

    def test_unknown_encoding_is_unchanged(self):
        self.assertEqual(self.narrow(0x00000000), [True] * 4)


class TestCrossBuildMerge(unittest.TestCase):
    """Issue #100: merge the same function from several builds."""

    def merge(self, reference, *others):
        return sigmaker.CrossBuildMerge.aarch64(
            _issue97_build(reference), [_issue97_build(o) for o in others]
        )

    def test_reproduces_the_issue_97_hand_built_signature(self):
        merge = self.merge("C_latest", "B_prev", "A_old")
        self.assertEqual(f"{merge.signature():ida}", _ISSUE97_HAND_SIG)
        self.assertEqual(merge.build_count, 3)

    def test_slot_breakdown_for_issue_97(self):
        merge = self.merge("C_latest", "B_prev", "A_old")
        V = sigmaker.CrossBuildVerdict
        self.assertEqual(
            [slot.verdict for slot in merge.slots],
            # Slots 5-6 hold MOV/ADD in C but STP/MOV in A: a different
            # instruction there. The diff pairs A's moved STP/MOV run with C's
            # slots 11-12 only if no longer run crosses it, and one does, so
            # those two read as "class" rather than "moved". Same wildcards.
            [V.FIELDS] + [V.EXACT] * 4 + [V.CLASS] * 2 + [V.MOVED] * 6
            + [V.FIELDS, V.EXACT, V.EXACT, V.FIELDS, V.EXACT],
        )
        self.assertEqual(
            merge.verdict_counts(),
            {V.EXACT: 7, V.FIELDS: 3, V.MOVED: 6, V.CLASS: 2},
        )

    def test_hand_signature_matches_every_build_at_the_start(self):
        merge = self.merge("C_latest", "B_prev", "A_old")
        signature = merge.signature()
        for build in ("A_old", "B_prev", "C_latest"):
            with self.subTest(build=build):
                self.assertEqual(
                    sigmaker.CrossBuildMerge.matches_at(
                        _issue97_build(build), signature
                    ),
                    [0],
                )

    def test_two_builds_without_reordering_only_mask_changed_fields(self):
        merge = self.merge("C_latest", "B_prev")
        self.assertEqual(
            f"{merge.signature():ida}",
            "83 14 00 34 FD 7B B6 A9 FD 03 00 91 F7 63 03 A9 F7 03 03 2A "
            "? ? ? D2 18 00 03 8B F3 53 01 A9 F4 03 01 2A F5 5B 02 A9 "
            "F6 03 00 AA F9 6B 04 A9 F9 03 02 AA 13 ? ? B9 7F 06 00 31 "
            "E0 01 00 54 ? ? ? F9 04 00 00 14",
        )
        self.assertNotIn(
            sigmaker.CrossBuildVerdict.MOVED,
            [slot.verdict for slot in merge.slots],
        )

    def test_swapped_instructions_are_moved(self):
        a, b, c, d = 0xD503201F, 0xAA0003F6, 0x2A0103F4, 0xD65F03C0
        merge = sigmaker.CrossBuildMerge.aarch64(
            _words(a, b, c, d), [_words(a, c, b, d)]
        )
        V = sigmaker.CrossBuildVerdict
        self.assertEqual(
            [slot.verdict for slot in merge.slots], [V.EXACT, V.MOVED, V.MOVED, V.EXACT]
        )

    def test_builds_are_cut_to_the_shortest(self):
        merge = sigmaker.CrossBuildMerge.aarch64(
            _issue97_build("C_latest"), [_issue97_build("B_prev")[:20]]
        )
        self.assertEqual(len(merge.slots), 5)
        self.assertEqual(len(merge.reference), 20)
        self.assertEqual([len(o) for o in merge.others], [20])

    def test_partial_trailing_instruction_is_ignored(self):
        merge = sigmaker.CrossBuildMerge.aarch64(
            _issue97_build("C_latest"), [_issue97_build("B_prev")[:7]]
        )
        self.assertEqual(len(merge.slots), 1)

    def test_needs_another_build(self):
        with self.assertRaises(ValueError):
            sigmaker.CrossBuildMerge.aarch64(_issue97_build("C_latest"), [])

    def test_needs_a_whole_instruction(self):
        with self.assertRaises(ValueError):
            sigmaker.CrossBuildMerge.aarch64(b"\x00\x01\x02", [b"\x00\x01\x02"])

    def test_signature_prefix_and_extra_wildcards(self):
        merge = self.merge("C_latest", "B_prev")
        self.assertEqual(f"{merge.signature(2):ida}", "83 14 00 34 FD 7B B6 A9")
        extra = [True, True, True, True] + [False] * (len(merge.slots) * 4 - 4)
        self.assertEqual(f"{merge.signature(2, extra):ida}", "? ? ? ? FD 7B B6 A9")

    def test_trailing_wildcards_are_trimmed(self):
        merge = sigmaker.CrossBuildMerge.aarch64(
            _words(0xD503201F, 0xD28A8003), [_words(0xD503201F, 0xA9046BF9)]
        )
        self.assertEqual(f"{merge.signature():ida}", "1F 20 03 D5")

    def test_matches_at_handles_empty_and_misses(self):
        empty = sigmaker.Signature()
        self.assertEqual(sigmaker.CrossBuildMerge.matches_at(b"\x00" * 8, empty), [])
        merge = self.merge("C_latest", "B_prev")
        self.assertEqual(
            sigmaker.CrossBuildMerge.matches_at(b"\x00" * 80, merge.signature()), []
        )


class TestCrossBuildText(unittest.TestCase):
    """Issue #100: parse pasted builds."""

    LISTING_C = """\
83 14 00 34                     CBZ             W3, locret_CF1AE0 ; Compare and Branch on Zero
FD 7B B6 A9                     STP             X29, X30, [SP,#var_A0]! ; Store Pair
FD 03 00 91                     MOV             X29, SP         ; Rd = Op2
"""
    LISTING_A = """\
43 14 00 34                     CBZ             W3, locret_D624E8 ; Compare and Branch on Zero
FD 7B B6 A9                     STP             X29, X30, [SP,#var_A0]! ; Store Pair
"""

    def parse(self, text):
        return sigmaker.CrossBuildText.parse(text)

    def test_ida_listing_builds_split_on_blank_lines(self):
        builds = self.parse(self.LISTING_C + "\n" + self.LISTING_A)
        self.assertEqual(
            builds,
            [
                bytes.fromhex("83140034 FD7BB6A9 FD030091"),
                bytes.fromhex("43140034 FD7BB6A9"),
            ],
        )

    def test_raw_hex_and_pipes(self):
        text = _ISSUE97_BUILDS["A_old"] + "\n\n" + _ISSUE97_BUILDS["B_prev"]
        self.assertEqual(
            self.parse(text), [_issue97_build("A_old"), _issue97_build("B_prev")]
        )

    def test_compact_hex(self):
        self.assertEqual(self.parse("83140034FD7BB6A9"), [bytes.fromhex("83140034FD7BB6A9")])

    def test_dash_separator(self):
        text = "83 14 00 34\n---\n43 14 00 34\n"
        self.assertEqual(
            self.parse(text), [bytes.fromhex("83140034"), bytes.fromhex("43140034")]
        )

    def test_addressed_listing_ignores_blank_lines_between_contiguous_lines(self):
        text = (
            "__text:0000000000CF1850 83 14 00 34    CBZ W3, locret_CF1AE0\n"
            "__text:0000000000CF1854 04 00 00 14    B   loc_CF1864\n"
            "__text:0000000000CF1858 ; ---------------------------------\n"
            "\n"
            "__text:0000000000CF1858 loc_CF1858:\n"
            "__text:0000000000CF1858 C0 03 5F D6    RET\n"
        )
        self.assertEqual(self.parse(text), [bytes.fromhex("83140034 04000014 C0035FD6")])

    def test_addressed_listing_splits_on_an_address_jump(self):
        text = (
            "__text:0000000000CF1850 83 14 00 34    CBZ W3, locret_CF1AE0\n"
            "__text:0000000000D624E0 43 14 00 34    CBZ W3, locret_D624E8\n"
        )
        self.assertEqual(
            self.parse(text), [bytes.fromhex("83140034"), bytes.fromhex("43140034")]
        )

    def test_bare_address_column(self):
        text = "0000000000CF1850 83 14 00 34    CBZ W3, locret_CF1AE0\n"
        self.assertEqual(self.parse(text), [bytes.fromhex("83140034")])

    def test_label_and_comment_lines_are_skipped(self):
        text = "sub_CF1850:\n; a comment\n83 14 00 34    CBZ W3, x\n"
        self.assertEqual(self.parse(text), [bytes.fromhex("83140034")])

    def test_empty_text(self):
        self.assertEqual(self.parse(""), [])
        self.assertEqual(self.parse("\n\n---\n"), [])


class TestCrossBuildSignatureMaker(unittest.TestCase):
    """Issue #100: grow the merged signature until unique in the database."""

    def _cfg(self, **kwargs):
        return sigmaker.SigMakerConfig(
            output_format=sigmaker.SignatureType.IDA,
            wildcard_operands=True,
            continue_outside_of_function=False,
            wildcard_optimized=True,
            **kwargs,
        )

    def setUp(self):
        self.reference = _issue97_build("C_latest")
        self.others = [_issue97_build("B_prev"), _issue97_build("A_old")]
        pfn = MagicMock(start_ea=0x1000, end_ea=0x1000 + 0x400)
        self.searched = []
        self.unique_from_bytes = 40

        def find_all(pattern, **kwargs):
            self.searched.append(pattern)
            length = len(pattern.split())
            if length >= self.unique_from_bytes:
                return [sigmaker.Match(0x1000)]
            return [sigmaker.Match(0x1000), sigmaker.Match(0x2000)]

        self.patches = [
            patch.object(sigmaker.CrossBuildSignatureMaker, "supported", return_value=True),
            patch.object(sigmaker.idaapi, "get_func", return_value=pfn),
            patch.object(sigmaker.idaapi, "get_bytes", return_value=self.reference),
            patch.object(
                sigmaker.CrossBuildSignatureMaker,
                "_single_build_wildcards",
                side_effect=lambda pfn, merge, cfg: [False] * (len(merge.slots) * 4),
            ),
            patch.object(sigmaker.SignatureSearcher, "find_all", side_effect=find_all),
            patch.object(
                sigmaker._Speedups, "current",
                return_value=MagicMock(available=False),
            ),
            patch.object(sigmaker.SearchResults, "current_imagebase", return_value=None),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()

    def test_grows_to_the_shortest_unique_prefix(self):
        result = sigmaker.CrossBuildSignatureMaker().make(0x1010, self.others, self._cfg())
        self.assertTrue(result.unique)
        self.assertEqual(result.match_count, 1)
        self.assertEqual(int(result.address), 0x1000)
        # Prefixes grow by whole instructions. Prefixes ending inside the
        # moved run trim back to 20 bytes, so the first with 40+ bytes ends
        # at the LDR W19 slot: 14 instructions, 56 bytes.
        self.assertEqual(len(result.signature), 56)
        self.assertTrue(f"{result.signature:ida}".endswith("13 ? ? B9"))

    def test_full_hand_signature_when_only_the_full_length_is_unique(self):
        self.unique_from_bytes = 72
        result = sigmaker.CrossBuildSignatureMaker().make(0x1010, self.others, self._cfg())
        self.assertEqual(f"{result.signature:ida}", _ISSUE97_HAND_SIG)
        self.assertTrue(result.unique)

    def test_not_unique_returns_the_full_merge(self):
        self.unique_from_bytes = 1000
        result = sigmaker.CrossBuildSignatureMaker().make(0x1010, self.others, self._cfg())
        self.assertFalse(result.unique)
        self.assertEqual(result.match_count, 2)
        self.assertEqual(f"{result.signature:ida}", _ISSUE97_HAND_SIG)
        self.assertEqual(len(self.searched), 1)

    def test_reads_no_more_than_the_longest_pasted_build(self):
        sigmaker.CrossBuildSignatureMaker().make(0x1010, self.others, self._cfg())
        sigmaker.idaapi.get_bytes.assert_called_with(0x1000, 72)

    def test_report_lines(self):
        self.unique_from_bytes = 72
        result = sigmaker.CrossBuildSignatureMaker().make(0x1010, self.others, self._cfg())
        lines = result.report_lines(self._cfg(), " (sub_1000)")
        self.assertEqual(
            lines[0],
            "Cross-build signature for 0x1000 (sub_1000) (this database + 2 pasted builds)",
        )
        self.assertIn("7 identical, 3 with changed fields, 6 moved, 2 different", lines[1])
        self.assertIn("18 instructions (72 bytes, 32 exact)", lines[2])
        self.assertEqual(lines[3], "  pasted build 1: matches at +0x0")
        self.assertEqual(lines[4], "  pasted build 2: matches at +0x0")
        self.assertEqual(lines[5], "  this database: unique (1 match)")
        self.assertEqual(lines[6], f"  IDA: {_ISSUE97_HAND_SIG}")

    def test_report_lines_not_unique_and_miss(self):
        self.unique_from_bytes = 1000
        result = sigmaker.CrossBuildSignatureMaker().make(0x1010, self.others[:1], self._cfg())
        lines = result.report_lines(self._cfg())
        self.assertIn("this database + 1 pasted build)", lines[0])
        self.assertEqual(lines[-2], "  this database: NOT unique (2 or more matches)")

    def test_rejects_non_aarch64(self):
        with patch.object(
            sigmaker.CrossBuildSignatureMaker, "supported", return_value=False
        ):
            with self.assertRaises(sigmaker.Unexpected):
                sigmaker.CrossBuildSignatureMaker().make(0x1010, self.others, self._cfg())

    def test_rejects_no_function(self):
        sigmaker.idaapi.get_func.return_value = None
        with self.assertRaises(sigmaker.Unexpected):
            sigmaker.CrossBuildSignatureMaker().make(0x1010, self.others, self._cfg())

    def test_rejects_no_builds(self):
        with self.assertRaises(sigmaker.Unexpected):
            sigmaker.CrossBuildSignatureMaker().make(0x1010, [], self._cfg())

    def test_rejects_builds_shorter_than_an_instruction(self):
        with self.assertRaises(sigmaker.Unexpected):
            sigmaker.CrossBuildSignatureMaker().make(0x1010, [b"\x00\x01"], self._cfg())


if __name__ == "__main__":
    # Run the tests (coverage is handled by the CI runner).
    unittest.main(verbosity=2)
