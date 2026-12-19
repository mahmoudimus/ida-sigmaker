import dataclasses
import json
import logging
import os
import pathlib
import shutil
import sys
import tempfile
import unittest
import warnings
from unittest.mock import patch

sys.path.insert(0, pathlib.Path(__file__).parent.as_posix())

# Import the base test case
from coveredtestcase import CoverageTestCase

logger = logging.getLogger(__name__)
logger.setLevel(logging.DEBUG)

# Context manager to suppress warnings from IDA Pro modules during import
with warnings.catch_warnings():
    warnings.filterwarnings("ignore")
    import idapro
    import idaapi

    import sigmaker


class CoveredIntegrationTest(CoverageTestCase):
    coverage_data_file = ".coverage.integration"


class TestIntegrationWithRealBinary(CoveredIntegrationTest):
    """Integration tests that use real IDA Pro API against a compiled binary"""

    @classmethod
    def setUpClass(cls):
        """Build the test binary, open database once for all tests"""
        cls.tests_dir = pathlib.Path(__file__).parent
        cls.binary_path = cls.tests_dir / "_resources/bin/test_binary.exe"
        cls.tempdir = None
        cls.temp_binary_path = None
        cls.database_opened = False

        if not cls.binary_path.exists():
            logger.warning("Test binary not found at any expected location")
            raise unittest.SkipTest("Test binary not available")

        # Create temporary directory and copy binary for idalib compatibility
        cls.tempdir = pathlib.Path(tempfile.mkdtemp())
        cls.temp_binary_path = cls.tempdir / cls.binary_path.name
        shutil.copy(cls.binary_path, cls.temp_binary_path)

        # Open database once for all tests
        logger.debug("Opening database %s...", cls.temp_binary_path)
        result = idapro.open_database(str(cls.temp_binary_path), True)
        logger.debug("Open result: %s", result)

        if result != 0:
            raise unittest.SkipTest(f"Failed to open database. Result code: {result}")

        # Run auto analysis
        idaapi.auto_wait()
        cls.database_opened = True

        # Store commonly used values
        cls.min_ea = idaapi.inf_get_min_ea()
        cls.max_ea = idaapi.inf_get_max_ea()

        logger.debug(
            "Min EA: %s, Max EA: %s, BADADDR: %s",
            hex(cls.min_ea),
            hex(cls.max_ea),
            hex(idaapi.BADADDR),
        )

        # Debug: List all segments
        seg = idaapi.get_first_seg()
        seg_count = 0
        while seg:
            seg_count += 1
            logger.debug(
                "Segment %d: %s - %s, type: %s",
                seg_count,
                hex(seg.start_ea),
                hex(seg.end_ea),
                hex(seg.type),
            )
            seg = idaapi.get_next_seg(seg.start_ea)

        logger.debug("Total segments found: %d", seg_count)

        # Call parent setUpClass to start coverage
        super().setUpClass()

    @classmethod
    def tearDownClass(cls):
        """Close database and clean up temporary directory"""
        if cls.database_opened:
            logger.debug("Closing database...")
            idapro.close_database()
            cls.database_opened = False

        if cls.tempdir and cls.tempdir.exists():
            logger.debug("Cleaning up temporary directory...")
            shutil.rmtree(cls.tempdir)

        # Call parent tearDownClass to stop coverage and generate reports
        super().tearDownClass()

    def get_code_address(self):
        """Get a code address for testing by looking through segments."""
        # First try to find a code segment
        seg = idaapi.get_first_seg()
        while seg:
            if seg.start_ea != idaapi.BADADDR and seg.end_ea != idaapi.BADADDR:
                # Look for code in this segment
                for ea in range(seg.start_ea, min(seg.start_ea + 0x1000, seg.end_ea)):
                    if idaapi.is_code(idaapi.get_flags(ea)):
                        logger.debug(
                            f"Found code address {hex(ea)} in segment {hex(seg.start_ea)}-{hex(seg.end_ea)}"
                        )
                        return ea
            seg = idaapi.get_next_seg(seg.start_ea)

        # Fallback: try the original method
        logger.debug(
            f"Trying fallback method: min_ea={hex(self.min_ea)}, max_ea={hex(self.max_ea)}"
        )
        for ea in range(self.min_ea, min(self.min_ea + 0x1000, self.max_ea)):
            if idaapi.is_code(idaapi.get_flags(ea)):
                logger.debug(f"Found code address {hex(ea)} in fallback search")
                return ea

        logger.warning("No code addresses found in any segments")
        return None
    
    def test_ida_version(self):
        """Test the IDA version"""       
        version_str: str = idaapi.get_kernel_version()
        major, minor = map(int, version_str.split("."))
        
        self.assertIsInstance(sigmaker.IDAVersionInfo.ida_version(), sigmaker.IDAVersionInfo)
        self.assertEqual(sigmaker.ida_version(), (major, minor))
        self.assertGreater(sigmaker.IDAVersionInfo.ida_version(), (major, max(0, minor - 1)))
        self.assertLess(sigmaker.IDAVersionInfo.ida_version(), (major, minor + 1))
        self.assertEqual(sigmaker.IDAVersionInfo.ida_version().sdk_version, idaapi.IDA_SDK_VERSION)
        self.assertEqual(sigmaker.IDAVersionInfo.ida_version().major, major)
        self.assertEqual(sigmaker.IDAVersionInfo.ida_version().minor, minor)

    def test_idalib_defaults_to_headless_search_services(self):
        self.assertFalse(idaapi.is_idaq())
        self.assertIs(sigmaker.UIServices.current(), sigmaker._HEADLESS_UI)

    def test_load_binary_with_ida(self):
        """Test loading the binary with IDA and basic analysis"""
        # Database is already opened in setUpClass

        # Check for valid addresses (not BADADDR)
        self.assertNotEqual(self.min_ea, idaapi.BADADDR, "min_ea should not be BADADDR")
        self.assertNotEqual(self.max_ea, idaapi.BADADDR, "max_ea should not be BADADDR")
        self.assertGreater(
            self.max_ea, self.min_ea, "Database should have valid address range"
        )

        # Check that we can access segments
        seg = idaapi.get_first_seg()
        if seg:
            self.assertIsNotNone(
                seg.start_ea, "First segment should have a start address"
            )
            logger.debug("Found segment: %s - %s", hex(seg.start_ea), hex(seg.end_ea))

        # Verify we can read bytes from the database
        if seg:
            # Read some bytes from the first segment
            bytes_data = idaapi.get_bytes(
                seg.start_ea, min(16, seg.end_ea - seg.start_ea)
            )
            self.assertIsInstance(
                bytes_data, bytes, "Should be able to read bytes from database"
            )
            self.assertGreater(
                len(bytes_data), 0, "Should read some bytes from database"
            )

    def test_signature_patterns_from_binary(self):
        """Test that we can identify the instruction patterns from the examples using real IDA APIs"""
        # Database is already opened in setUpClass

        # Use real IDA APIs to search for patterns
        # Search for the mov pattern: C7 44 24 (which is mov [rsp+...], ...)
        search_pattern = b"\xc7\x44\x24"

        mov_positions = []
        current_ea = self.min_ea
        while current_ea < self.max_ea - 3:
            # Read bytes at current position and check for pattern
            bytes_at_pos = idaapi.get_bytes(current_ea, 3)
            if bytes_at_pos == search_pattern:
                mov_positions.append(current_ea)
            current_ea += 1

        self.assertGreater(
            len(mov_positions), 0, "Should find mov [rsp+...] instructions"
        )

        # For each mov position, check the displacement byte
        found_target_instruction = False
        for pos in mov_positions:
            if pos + 4 < self.max_ea:
                displacement = idaapi.get_byte(pos + 3)
                if displacement == 0x34:  # [rsp+0x34]
                    # This is our target instruction
                    # Verify the full pattern C7 44 24 34 00 00 00 00
                    full_pattern = idaapi.get_bytes(pos, 8)
                    expected = b"\xc7\x44\x24\x34\x00\x00\x00\x00"
                    self.assertEqual(
                        full_pattern,
                        expected,
                        f"MOV pattern at position {hex(pos)} should match",
                    )
                    found_target_instruction = True

        self.assertTrue(
            found_target_instruction,
            "Should find the target [rsp+0x34] instruction",
        )

    def test_wildcard_pattern_matching(self):
        """Test wildcard pattern matching against the real binary using IDA APIs"""
        # Database is already opened in setUpClass

        # Pattern: C7 44 24 ? ? ? ? ? (should match both test cases)
        test_pattern = b"\xc7\x44\x24"  # This is the non-wildcard part

        matches = []
        current_ea = self.min_ea
        while current_ea < self.max_ea - 3:
            bytes_at_pos = idaapi.get_bytes(current_ea, 3)
            if bytes_at_pos == test_pattern:
                if current_ea + 8 <= self.max_ea:
                    matches.append(current_ea)
            current_ea += 1

        self.assertGreaterEqual(
            len(matches),
            2,
            "Should find at least 2 MOV instructions matching the wildcard pattern",
        )

        found_displacements = set()
        for match_pos in matches:
            displacement = idaapi.get_byte(match_pos + 3)
            found_displacements.add(displacement)

        self.assertIn(0x30, found_displacements, "Should find [rsp+0x30] displacement")
        self.assertIn(0x34, found_displacements, "Should find [rsp+0x34] displacement")

    def test_search_signature_string_ida_format(self):
        searcher = sigmaker.SignatureSearcher.from_signature("48 8B ? 48 89")
        results = searcher.search()  # Should not raise exception
        self.assertIsInstance(results, sigmaker.SearchResults)
        self.assertEqual(results.signature_str, "48 8B ? 48 89")
        self.assertEqual(len(results.matches), 4)
        self.assertIsInstance(results.matches[0], sigmaker.Match)

    def test_search_signature_string_byte_array_format(self):
        searcher = sigmaker.SignatureSearcher.from_signature(
            "\\x48\\x8B\\x00\\x48\\x89 xx?xx"
        )
        results = searcher.search()  # Should not raise exception
        self.assertIsInstance(results, sigmaker.SearchResults)
        self.assertEqual(results.signature_str, "48 8B ? 48 89")
        self.assertEqual(len(results.matches), 4)
        self.assertIsInstance(results.matches[0], sigmaker.Match)

    def test_search_signature_string_bitmask_format(self):
        searcher = sigmaker.SignatureSearcher.from_signature(
            "0x48, 0x8B, 0x00, 0x48, 0x89 0b11011"
        )
        results = searcher.search()  # Should not raise exception
        self.assertIsInstance(results, sigmaker.SearchResults)
        self.assertEqual(results.signature_str, "48 8B ? 48 89")
        self.assertEqual(len(results.matches), 4)
        self.assertIsInstance(results.matches[0], sigmaker.Match)

    def test_batch_signature_search_against_real_binary(self):
        results = sigmaker.BatchSignatureSearcher.from_text(
            "first := 48 8B ? 48 89\n"
            "second = 48 8B ?? 48 89\n"
            "missing = DE AD BE EF 01 23 45 67 89 AB CD EF"
        ).search()

        self.assertEqual(len(results), 3)
        self.assertEqual(results.error_count, 0)
        self.assertEqual(results[0].status, "matched")
        self.assertEqual(results[0].matches, results[1].matches)
        self.assertIs(results[0].matches[0], results[1].matches[0])
        self.assertTrue(all(hit.rva is not None for hit in results[0].matches))
        self.assertEqual(results[2].status, "no_matches")

        payload = json.loads(f"{results:json}")
        self.assertEqual(payload["entry_count"], 3)
        self.assertEqual(payload["entries"][0]["match_count"], 4)
        self.assertIn("match_file_offsets", f"{results:csv}")

    @unittest.skipUnless(sigmaker.SIMD_SPEEDUP_AVAILABLE, "SIMD not built")
    def test_no_simd_nibble_fallback_matches_simd_results(self):
        pattern = "E? 8? 0A 00 00 48 89 C7"
        buf = sigmaker.InMemoryBuffer.load(
            mode=sigmaker.InMemoryBuffer.LoadMode.SEGMENTS
        )
        expected = sigmaker.SignatureSearcher.find_all(pattern, buf=buf)
        self.assertGreater(len(expected), 0)

        with sigmaker._Speedups.use(sigmaker._Speedups()):
            actual = sigmaker.SignatureSearcher.find_all(pattern, buf=buf)

        self.assertEqual(actual, expected)

    def test_signature_occurrence_finding(self):
        test_signatures = [
            "48 8B",  # MOV rax, ...
            "48 89",  # MOV ..., rax
            "C3",  # RET
        ]
        for sig in test_signatures:
            searcher = sigmaker.SignatureSearcher.from_signature(sig)
            results = searcher.search()
            self.assertIsInstance(
                results.matches, list, f"Should return list for signature: {sig}"
            )
            if sig == "C3":
                self.assertGreater(
                    len(results.matches),
                    0,
                    f"Should find at least one occurrence of {sig}",
                )

    def test_signature_uniqueness_check(self):
        unique_sig = "48 83 EC 28 48 8B 05 F5"
        searcher = sigmaker.SignatureSearcher.from_signature(unique_sig)
        results = searcher.search()
        is_unique = len(results.matches) == 1
        self.assertIsInstance(is_unique, bool, "Should return boolean")

        common_sig = "48"  # Single byte; should not be unique
        searcher = sigmaker.SignatureSearcher.from_signature(common_sig)
        results = searcher.search()
        is_unique = len(results.matches) == 1
        self.assertFalse(is_unique, "Single byte signature should not be unique")

    def test_generate_unique_signature_basic(self):
        signature_maker = sigmaker.SignatureMaker()

        # Find a code address
        func_ea = self.get_code_address()

        assert func_ea is not None, "Should find at least one code address"

        try:
            ctx = sigmaker.SigMakerConfig(
                output_format=sigmaker.SignatureType.IDA,
                wildcard_operands=False,
                continue_outside_of_function=True,
                wildcard_optimized=False,
                max_single_signature_length=100,
                ask_longer_signature=False,
            )
            result = signature_maker.make_signature(func_ea, ctx)
            self.assertIsInstance(result, sigmaker.GeneratedSignature)
            self.assertIsInstance(result.signature, sigmaker.Signature)
            self.assertGreater(
                len(result.signature), 0, "Should generate non-empty signature"
            )
            for sig_byte in result.signature:
                self.assertIsInstance(sig_byte, sigmaker.SignatureByte)
        except sigmaker.Unexpected as e:
            self.skipTest(f"Could not generate unique signature: {e}")

    def debug_unique(self, sigmaker_obj, ea, **kw):
        ctx = sigmaker.SigMakerConfig(
            output_format=sigmaker.SignatureType.IDA,
            wildcard_operands=kw.get("wildcard_operands", True),
            continue_outside_of_function=kw.get("continue_outside", False),
            wildcard_optimized=kw.get("wildcard_optimized", True),
            max_single_signature_length=kw.get("max_len", 256),
            ask_longer_signature=False,
        )
        sm = sigmaker_obj  # SignatureMaker instance
        sig = sigmaker.Signature()
        cur = ea
        used = 0
        while True:
            ins = idaapi.insn_t()
            n = idaapi.decode_insn(ins, cur)
            if n <= 0:
                print("decode stop")
                break
            sm._append_operand_aware(
                sig, cur, ins, ctx.wildcard_operands, ctx.wildcard_optimized
            )
            txt = f"{sig:ida}"
            hits = sm._find_signature_occurrences(txt)
            print(f"len={len(sig):4d} used={used+n:4d} hits={len(hits)} ea={hex(cur)}")
            if len(hits) == 1:
                print("unique!")
                break
            cur += n
            used += n
            if used > ctx.max_single_signature_length:
                print("hit cap")
                break

    def test_generate_signature_with_wildcards(self):
        sig_txt_ida = "E8 ? ? ? ? 48 89 C7"
        res_exact = sigmaker.SignatureSearcher.from_signature(sig_txt_ida).search()
        self.assertEqual(
            len(res_exact.matches),
            1,
            f"Expected unique exact match, got {len(res_exact.matches)}",
        )
        anchor_ea = res_exact.matches[0]

        gen_ctx = sigmaker.SigMakerConfig(
            output_format=sigmaker.SignatureType.IDA,
            wildcard_operands=True,
            continue_outside_of_function=False,  # stay within the function
            wildcard_optimized=True,
            max_single_signature_length=100,
            ask_longer_signature=False,
        )
        result = sigmaker.SignatureMaker().make_signature(anchor_ea, gen_ctx)
        self.assertIsInstance(result.signature, sigmaker.Signature)
        sig_txt_dq = " ".join(
            [x if x != "?" else "??" for x in sig_txt_ida.split(" ")]
        )  # ida uses ? for wildcards, x64dbg uses ??
        self.assertEqual(f"{result.signature:x64dbg}", sig_txt_dq)
        self.assertTrue(any(b.is_wildcard for b in result.signature))

    def test_generate_signature_for_range(self):
        signature_maker = sigmaker.SignatureMaker()

        start_ea = self.get_code_address()

        assert start_ea is not None, "Should find at least one code address"

        end_ea = start_ea + 16

        try:
            ctx = sigmaker.SigMakerConfig(
                output_format=sigmaker.SignatureType.IDA,
                wildcard_operands=False,
                continue_outside_of_function=False,
                wildcard_optimized=False,
            )
            result = signature_maker.make_signature(start_ea, ctx, end=end_ea)
            self.assertIsInstance(result, sigmaker.GeneratedSignature)
            self.assertIsInstance(result.signature, sigmaker.Signature)
            self.assertGreater(
                len(result.signature), 0, "Should generate non-empty signature"
            )
        except sigmaker.Unexpected as e:
            self.skipTest(f"Could not generate range signature: {e}")

    def test_wildcard_operands_preserves_x86_immediates(self):
        """An immediate like the 0xB883480000001528 in `mov rax, ...` must
        survive the wildcard_operands=True path. Before the
        WildcardPolicy.for_x86 fix, the 8 immediate bytes were blanked to
        ``?? ?? ?? ?? ?? ?? ?? ??``; after the fix, they stay concrete and
        make the signature unique.
        """
        # `mov rax, 0xB883480000001528` encodes as
        # `48 B8 28 15 00 00 00 48 83 B8` (REX.W + B8 opcode + 8-byte LE imm).
        mov_rax_bytes = "48 B8 28 15 00 00 00 48 83 B8"
        exact_hits = sigmaker.SignatureSearcher.from_signature(mov_rax_bytes).search()
        self.assertEqual(
            len(exact_hits.matches),
            1,
            f"Test binary should have exactly one match for {mov_rax_bytes!r}, "
            f"got {len(exact_hits.matches)}",
        )
        anchor_ea = exact_hits.matches[0]

        gen_ctx = sigmaker.SigMakerConfig(
            output_format=sigmaker.SignatureType.IDA,
            wildcard_operands=True,
            continue_outside_of_function=False,
            wildcard_optimized=True,
            max_single_signature_length=64,
            ask_longer_signature=False,
        )
        result = sigmaker.SignatureMaker().make_signature(anchor_ea, gen_ctx)
        self.assertIsInstance(result.signature, sigmaker.Signature)

        # The signature SHOULD include the literal immediate bytes 0x28 and
        # 0x15 (the low two bytes of the 64-bit immediate). Before the fix
        # they would have been wildcards.
        non_wildcard_values = [
            b.value for b in result.signature if not b.is_wildcard
        ]
        self.assertIn(
            0x28,
            non_wildcard_values,
            "Low byte of the immediate (0x28) should survive as a concrete "
            "byte, not be wildcarded.",
        )
        self.assertIn(
            0x15,
            non_wildcard_values,
            "Second byte of the immediate (0x15) should survive as a "
            "concrete byte, not be wildcarded.",
        )

    def test_minimal_function_signature_against_real_function(self):
        """MinimalFunctionSignatureGenerator returns a unique signature
        inside the chosen function in the test binary."""
        start_ea = self.get_code_address()
        self.assertIsNotNone(start_ea, "Should find at least one code address")

        pfn = idaapi.get_func(start_ea)
        if pfn is None:
            self.skipTest("Chosen code address is not inside a function")

        ctx = sigmaker.SigMakerConfig(
            output_format=sigmaker.SignatureType.IDA,
            wildcard_operands=False,
            continue_outside_of_function=False,
            wildcard_optimized=False,
            ask_longer_signature=False,
            max_single_signature_length=128,
        )

        try:
            generator = sigmaker.MinimalFunctionSignatureGenerator(
                sigmaker.InstructionProcessor(sigmaker.OperandProcessor())
            )
            result = generator.generate(pfn, ctx)
        except sigmaker.Unexpected as e:
            self.skipTest(f"No unique sig within function: {e}")

        self.assertIsInstance(result, sigmaker.GeneratedSignature)
        self.assertGreaterEqual(
            len(result.signature),
            sigmaker.MinimalFunctionSignatureGenerator.MIN_USEFUL_SIG_BYTES,
        )

        ida_text = f"{result.signature:ida}"
        matches = sigmaker.SignatureSearcher.find_all(ida_text)
        self.assertEqual(
            len(matches), 1, f"Expected exactly one match for {ida_text}"
        )

        match_ea = int(matches[0])
        self.assertGreaterEqual(match_ea, pfn.start_ea)
        self.assertLess(match_ea, pfn.end_ea)

    def test_generate_signature_error_handling(self):
        signature_maker = sigmaker.SignatureMaker()

        ctx = sigmaker.SigMakerConfig(
            output_format=sigmaker.SignatureType.IDA,
            wildcard_operands=False,
            continue_outside_of_function=True,
            wildcard_optimized=False,
            max_single_signature_length=100,
            ask_longer_signature=False,
        )

        with self.assertRaises(sigmaker.Unexpected):
            signature_maker.make_signature(idaapi.BADADDR, ctx)

    def test_add_byte_to_signature(self):
        """Test adding bytes to signature using real IDA Pro API"""
        signature = sigmaker.Signature()

        # Use real IDA Pro addresses from the loaded binary
        # Start from the beginning of the first code segment
        start_addr = self.min_ea
        if start_addr == idaapi.BADADDR:
            self.skipTest("No valid addresses found in binary")

        # Add a few bytes to the signature
        signature.add_byte_to_signature(start_addr, False)
        self.assertEqual(len(signature), 1)
        self.assertFalse(signature[0].is_wildcard)

        # Add another byte as wildcard
        signature.add_byte_to_signature(start_addr + 1, True)
        self.assertEqual(len(signature), 2)
        self.assertTrue(signature[1].is_wildcard)

        # Add multiple bytes
        signature.add_bytes_to_signature(start_addr + 2, 1, False)
        self.assertEqual(len(signature), 3)
        self.assertFalse(signature[2].is_wildcard)

        # Verify the signature was built correctly
        self.assertGreater(len(signature), 0)
        for i, sig_byte in enumerate(signature):
            self.assertIsInstance(sig_byte, sigmaker.SignatureByte)
            if i == 1:  # Second byte should be wildcard
                self.assertTrue(sig_byte.is_wildcard)
            else:
                self.assertFalse(sig_byte.is_wildcard)

    @unittest.skipUnless(sigmaker.SIMD_SPEEDUP_AVAILABLE, "SIMD not built")
    def test_real_binary_pattern_search(self):
        """Test searching for the actual pattern that exists in the test binary."""
        # Read the actual test binary

        try:
            with open(self.binary_path, "rb") as f:
                binary_data = f.read()

            data_view = memoryview(binary_data)

            # Test the exact pattern from the failing integration test
            pattern = "E8 ?? ?? ?? ?? 48 89 C7"
            print(f"\n=== Testing pattern '{pattern}' in real binary ===")

            # Create SIMD signature
            sig = sigmaker.simd_scan.Signature(pattern)

            # Search for the pattern
            result = sigmaker.simd_scan.scan_bytes(data_view, sig)

            print(f"Pattern '{pattern}' found at offset: {result}")

            if result == -1:
                print("Pattern not found! This indicates a bug in SIMD search.")
                # Let's try some debugging
                print("Binary size:", len(binary_data))
                print("Pattern length:", len(pattern.split()))

                # Check if the pattern exists at the expected location
                expected_offset = 3595  # 0xe0b
                if expected_offset + 8 <= len(binary_data):
                    bytes_at_expected = binary_data[
                        expected_offset : expected_offset + 8
                    ]
                    print(
                        f"Bytes at expected offset {expected_offset}: {' '.join(f'{b:02X}' for b in bytes_at_expected)}"
                    )

                    # Test exact match at expected location
                    exact_pattern = "E8 80 0A 00 00 48 89 C7"
                    exact_sig = sigmaker.simd_scan.Signature(exact_pattern)
                    exact_result = sigmaker.simd_scan.scan_bytes(data_view, exact_sig)
                    print(f"Exact pattern search result: {exact_result}")

                    if exact_result != expected_offset:
                        print(
                            f"ERROR: Expected exact pattern at {expected_offset}, but found at {exact_result}"
                        )
                    else:
                        print(
                            "Exact pattern found correctly, wildcard search is the issue"
                        )

            # The pattern should be found at offset 3595
            expected_offset = 3595
            self.assertEqual(
                result,
                expected_offset,
                f"Pattern should be found at offset {expected_offset}, got {result}",
            )

        except FileNotFoundError:
            self.skipTest(f"Test binary not found at {self.binary_path}")
        except Exception as e:
            self.fail(f"Error reading test binary: {e}")

    @unittest.skipUnless(sigmaker.SIMD_SPEEDUP_AVAILABLE, "SIMD not built")
    def test_ida_environment_simulation(self):
        """Test SIMD search under conditions that simulate the IDA environment."""
        # Read the actual test binary

        try:
            with open(self.binary_path, "rb") as f:
                binary_data = f.read()

            print("\n=== IDA Environment Simulation ===")
            print(f"Binary size: {len(binary_data)} bytes")

            # Simulate InMemoryBuffer.load(mode=InMemoryBuffer.LoadMode.FILE)
            # This should create a memoryview similar to what IDA does
            data_view = memoryview(binary_data)

            # Test the exact pattern from the failing test
            pattern = "E8 ?? ?? ?? ?? 48 89 C7"
            sig = sigmaker.simd_scan.Signature(pattern)

            print(f"Testing pattern: {pattern}")
            print(f"Data view type: {type(data_view)}")
            print(f"Data view length: {len(data_view)}")

            # Check if the pattern exists at the expected location
            expected_offset = 3595
            if expected_offset + 8 <= len(data_view):
                bytes_at_expected = bytes(
                    data_view[expected_offset : expected_offset + 8]
                )
                print(
                    f"Bytes at offset {expected_offset}: {' '.join(f'{b:02X}' for b in bytes_at_expected)}"
                )

                # Verify the pattern matches
                expected_bytes = b"\xe8\x80\x0a\x00\x00\x48\x89\xc7"
                pattern_matches = bytes_at_expected == expected_bytes
                print(f"Pattern matches expected: {pattern_matches}")

            # Now test the SIMD search
            result = sigmaker.simd_scan.scan_bytes(data_view, sig)
            print(f"SIMD search result: {result}")

            if result == -1:
                print("SIMD search failed to find pattern!")
                # Let's try a different approach - search for smaller patterns
                print("\n=== Debugging with smaller patterns ===")

                # Test exact pattern without wildcards
                exact_pattern = "E8 80 0A 00 00 48 89 C7"
                exact_sig = sigmaker.simd_scan.Signature(exact_pattern)
                exact_result = sigmaker.simd_scan.scan_bytes(data_view, exact_sig)
                print(f"Exact pattern search result: {exact_result}")

                # Test single byte pattern
                single_pattern = "E8"
                single_sig = sigmaker.simd_scan.Signature(single_pattern)
                single_result = sigmaker.simd_scan.scan_bytes(data_view, single_sig)
                print(f"Single byte 'E8' search result: {single_result}")

                if single_result != -1:
                    print(f"Found 'E8' at offset {single_result}")
                    # Check what comes after
                    if single_result + 8 <= len(data_view):
                        next_bytes = bytes(data_view[single_result : single_result + 8])
                        print(
                            f"Next 8 bytes after 'E8': {' '.join(f'{b:02X}' for b in next_bytes)}"
                        )

            # The test should pass if SIMD finds the pattern
            self.assertEqual(
                result,
                expected_offset,
                f"SIMD search should find pattern at offset {expected_offset}, got {result}",
            )

        except FileNotFoundError:
            self.skipTest(f"Test binary not found at {self.binary_path}")
        except Exception as e:
            self.fail(f"Error in IDA simulation test: {e}")


class OpenedFixtureIntegrationTest(CoveredIntegrationTest):
    """Open a checked-in fixture in an isolated temporary IDALIB database."""

    _fixture_parts: tuple[str, ...]

    @classmethod
    def setUpClass(cls):
        cls.fixture_path = pathlib.Path(__file__).parent / "_resources"
        cls.fixture_path = cls.fixture_path.joinpath(*cls._fixture_parts)
        if not cls.fixture_path.is_file():
            raise unittest.SkipTest(f"Fixture not found: {cls.fixture_path}")

        cls.tempdir = pathlib.Path(tempfile.mkdtemp())
        cls.database_path = cls.tempdir / cls.fixture_path.name
        shutil.copy(cls.fixture_path, cls.database_path)
        result = idapro.open_database(str(cls.database_path), True)
        if result != 0:
            shutil.rmtree(cls.tempdir)
            raise unittest.SkipTest(
                f"Unable to open fixture with IDALIB: {result}"
            )

        idaapi.auto_wait()
        cls.database_opened = True
        super().setUpClass()

    @classmethod
    def tearDownClass(cls):
        try:
            if cls.database_opened:
                idapro.close_database()
                cls.database_opened = False
        finally:
            shutil.rmtree(cls.tempdir)
            super().tearDownClass()


class TestProjectRenameFixture(OpenedFixtureIntegrationTest):
    _fixture_parts = ("bin", "test_binary.exe")

    def resolve_in_steps(self, project):
        steps = sigmaker._project_resolution_steps(project)
        progress = []
        while True:
            try:
                progress.append(next(steps))
            except StopIteration as done:
                self.assertTrue(progress)
                self.assertTrue(all(isinstance(p, str) and p for p in progress))
                return done.value

    def test_project_resolution_matches_batch_after_cancellation(self):
        project = sigmaker._SignatureProject.from_table(
            "UniqueTarget = 41 57 41 56 41 55 41 54 55\n"
            "Common = 48 89\n"
            "Absent = DE AD BE EF 12 34 56 78\n"
            "Repeated = 41 56 41 55 41 54 55 57 56 53\n"
            "Repeated = 41 56 41 55 41 54 55 57 56 53\n"
            "Nibble = 41 55 41 54 55 57 56 53 48 8? EC 58"
        )
        expected = sigmaker._resolve_project(project)
        self.assertEqual(
            [r.status for r in expected],
            ["Unique", "Ambiguous", "Missing", "Unique", "Unique", "Unique"],
        )
        self.assertGreater(len(expected[1].matches), 2)
        self.assertEqual(expected[3].reason, "Duplicate name")
        steps = sigmaker._project_resolution_steps(project)
        with patch.object(idaapi, "get_bytes", wraps=idaapi.get_bytes) as read:
            while not read.called:
                self.assertIsInstance(next(steps), str)
            steps.close()
        with self.assertRaises(StopIteration) as stopped:
            next(steps)
        self.assertIsNone(stopped.exception.value)
        self.assertEqual(
            self.resolve_in_steps(project),
            [dataclasses.replace(r, matches=r.matches[:2]) for r in expected],
        )

    def test_export_and_apply_in_disposable_database(self):
        pattern = "41 57 41 56 41 55 41 54 55"
        project = sigmaker._SignatureProject.from_table(f"ReviewedExport = {pattern}")
        rows = sigmaker._resolve_project(project)
        self.assertTrue(rows[0].eligible(True), rows)
        ea, = rows[0].matches
        script = sigmaker._project_script(project, rows, [0], True)
        exec(script, {})
        self.assertEqual(idaapi.get_name(ea), "ReviewedExport")
        with self.assertRaises(RuntimeError):
            exec(script, {})

        project = sigmaker._SignatureProject.from_table(f"ReviewedApply = {pattern}")
        rows = sigmaker._resolve_project(project)
        self.assertFalse(rows[0].eligible(False))
        verified = self.resolve_in_steps(project)
        sigmaker._apply_project_renames(project, rows, [0], True, verified_rows=verified)
        self.assertEqual(idaapi.get_name(ea), "ReviewedApply")


class OperandFixtureIntegrationTest(OpenedFixtureIntegrationTest):
    """Shared decoded-instruction assertions for operand fixtures."""

    def _decode_instruction(self, ea, expected_bytes, mnemonic):
        instruction = idaapi.insn_t()
        self.assertEqual(idaapi.decode_insn(instruction, ea), len(expected_bytes))
        self.assertEqual(idaapi.get_bytes(ea, instruction.size), expected_bytes)
        self.assertEqual((idaapi.ua_mnem(ea) or "").upper(), mnemonic)
        return instruction

    @staticmethod
    def _signature_for_instruction(ea, instruction):
        signature = sigmaker.Signature()
        sigmaker.InstructionProcessor(
            sigmaker.OperandProcessor()
        ).append_instruction_to_sig(
            signature,
            ea,
            instruction,
            wildcard_operands=True,
            wildcard_optimized=True,
        )
        return signature


class TestSplitFunctionFixture(OpenedFixtureIntegrationTest):
    """Give the last decoy a tail below its entry, across another function."""

    _fixture_parts = ("x86_64", "minimal_signature.o")

    def test_entire_function_keeps_disjoint_chunks_separate(self):
        tail = idaapi.get_name_ea(idaapi.BADADDR, "sigmaker_minimal_target")
        entry = idaapi.get_name_ea(idaapi.BADADDR, "sigmaker_minimal_decoy_b")
        self.assertNotIn(idaapi.BADADDR, (tail, entry))
        self.assertLess(tail + 10, entry)
        self.assertTrue(idaapi.del_func(tail))
        function = idaapi.get_func(entry)
        self.assertIsNotNone(function)
        self.assertTrue(idaapi.append_func_tail(function, tail, tail + 10))

        function = idaapi.get_func(entry)
        self.assertEqual(
            sigmaker._function_ranges(function),
            ((entry, entry + 10), (tail, tail + 10)),
        )
        results = sigmaker._function_signatures(
            function, sigmaker.SigMakerConfig.quick_defaults()
        )
        self.assertEqual(
            [(int(result.address), format(result.signature, "ida")) for result in results],
            [
                (entry, "48 8D 05 ? ? ? ? B0 33 C3"),
                (tail, "48 8D 05 ? ? ? ? B0 31 C3"),
            ],
        )
        for result in results:
            matches = sigmaker.SignatureSearcher.find_all(format(result.signature, "ida"))
            self.assertEqual([int(match) for match in matches], [int(result.address)])


class TestX86MinimalSignatureFixture(OperandFixtureIntegrationTest):
    """Exercise minimal-function growth against controlled x86-64 functions."""

    _fixture_parts = ("x86_64", "minimal_signature.o")
    _function_names = (
        "sigmaker_minimal_target",
        "sigmaker_minimal_decoy_a",
        "sigmaker_minimal_decoy_b",
    )
    _short_unique_name = "sigmaker_minimal_short_unique"

    @classmethod
    def setUpClass(cls):
        fixture_path = pathlib.Path(__file__).parent / "_resources"
        fixture_path = fixture_path.joinpath(*cls._fixture_parts)
        if not fixture_path.is_file():
            raise AssertionError(f"Required fixture not found: {fixture_path}")
        super().setUpClass()

    def _function_eas(self):
        eas = [idaapi.get_name_ea(idaapi.BADADDR, name) for name in self._function_names]
        self.assertNotIn(idaapi.BADADDR, eas)
        return eas

    def _shared_prefix_signature(self):
        target_ea = self._function_eas()[0]
        instruction = self._decode_instruction(
            target_ea,
            idaapi.get_bytes(target_ea, 7),
            "LEA",
        )
        return self._signature_for_instruction(target_ea, instruction)

    def test_instruction_group_rip_relative_lea(self):
        group, = sigmaker._instruction_groups(self._function_eas()[0], 7)
        self.assertEqual((group.mode, group.mnemonic.upper()), ("x86-64", "LEA"))
        self.assertEqual(group.spans, ((2,), (2, 3, 4, 5, 6)))

    def test_wildcarded_rip_relative_prefix_is_shared(self):
        function_eas = self._function_eas()
        self.assertTrue(all(idaapi.get_func(ea) is not None for ea in function_eas))
        signature = self._shared_prefix_signature()

        self.assertEqual(f"{signature:ida}", "48 8D 05 ? ? ? ?")
        matches = sigmaker.SignatureSearcher.find_all(f"{signature:ida}")
        self.assertEqual([int(match) for match in matches], function_eas)

    def test_minimal_generator_grows_through_exact_discriminator(self):
        target_ea = self._function_eas()[0]
        function = idaapi.get_func(target_ea)
        self.assertIsNotNone(function)
        cfg = sigmaker.SigMakerConfig(
            output_format=sigmaker.SignatureType.IDA,
            wildcard_operands=True,
            continue_outside_of_function=False,
            wildcard_optimized=True,
            ask_longer_signature=False,
            max_single_signature_length=16,
        )

        result = sigmaker.MinimalFunctionSignatureGenerator(
            sigmaker.InstructionProcessor(sigmaker.OperandProcessor())
        ).generate(function, cfg)

        self.assertEqual(f"{result.signature:ida}", "48 8D 05 ? ? ? ? B0 31")
        self.assertEqual(result.address, sigmaker.Match(target_ea))
        self.assertFalse(result.signature[-1].is_wildcard)
        matches = sigmaker.SignatureSearcher.find_all(f"{result.signature:ida}")
        self.assertEqual([int(match) for match in matches], [target_ea])

    def test_minimal_generator_rejects_unique_signatures_shorter_than_minimum(self):
        short_ea = idaapi.get_name_ea(idaapi.BADADDR, self._short_unique_name)
        self.assertNotEqual(short_ea, idaapi.BADADDR)
        function = idaapi.get_func(short_ea)
        self.assertIsNotNone(function)
        cfg = sigmaker.SigMakerConfig(
            output_format=sigmaker.SignatureType.IDA,
            wildcard_operands=False,
            continue_outside_of_function=False,
            wildcard_optimized=False,
            ask_longer_signature=False,
            max_single_signature_length=16,
        )

        with self.assertRaises(sigmaker.Unexpected):
            sigmaker.MinimalFunctionSignatureGenerator(
                sigmaker.InstructionProcessor(sigmaker.OperandProcessor())
            ).generate(function, cfg)


class TestThumbCombinedImmediateFixture(OperandFixtureIntegrationTest):
    """Characterize IDA's combined Thumb MOVS/LSLS representation for #86."""

    _fixture_parts = ("arm", "hal_cm.o")
    _combined_bytes = bytes.fromhex("01 24 24 06")

    def _combined_instruction(self):
        matches = []
        for ea in range(
            idaapi.inf_get_min_ea(),
            idaapi.inf_get_max_ea() - len(self._combined_bytes) + 1,
        ):
            if idaapi.get_bytes(ea, len(self._combined_bytes)) == self._combined_bytes:
                matches.append(ea)

        self.assertEqual(matches, [0x1C])

        ea = matches[0]
        instruction = idaapi.insn_t()
        self.assertEqual(idaapi.decode_insn(instruction, ea), 4)
        self.assertEqual(idaapi.get_bytes(ea, instruction.size), self._combined_bytes)
        return ea, instruction

    def _signature_for_combined_instruction(self, policy):
        ea, instruction = self._combined_instruction()
        with sigmaker.WildcardPolicy.use(policy):
            return self._signature_for_instruction(ea, instruction)

    def test_instruction_group_keeps_combined_thumb_item(self):
        ea, instruction = self._combined_instruction()
        group, = sigmaker._instruction_groups(ea, instruction.size)
        self.assertEqual((group.mode, group.size), ("Thumb", 4))
        self.assertEqual(group.spans, ((1, 2), (0, 2, 3)))

    def test_ida_combines_movs_and_lsls_as_non_offset_immediate(self):
        ea, instruction = self._combined_instruction()

        disassembly = idaapi.tag_remove(idaapi.generate_disasm_line(ea, 0) or "").upper()
        self.assertIn("MOVS", disassembly)
        self.assertIn("#0X1000000", disassembly)

        immediate = next(op for op in instruction if op.type == idaapi.o_imm)
        self.assertEqual(instruction.itype, idaapi.ARM_movl)
        self.assertEqual(idaapi.get_sreg(ea, idaapi.str2reg("T")), 1)
        self.assertEqual(immediate.value, 0x1000000)
        self.assertFalse(idaapi.is_off(idaapi.get_flags(ea), immediate.n))

    def test_default_policy_wildcards_combined_literal_immediate(self):
        signature = self._signature_for_combined_instruction(
            sigmaker.WildcardPolicy.for_arm()
        )
        self.assertEqual(f"{signature:ida}", "? ? ? ?")

    def test_disabling_immediate_value_keeps_combined_instruction_exact(self):
        default_policy = sigmaker.WildcardPolicy.for_arm()
        signature = self._signature_for_combined_instruction(
            sigmaker.WildcardPolicy(
                default_policy.allowed_types - {sigmaker.WildcardPolicy.BaseKind.IMM},
            )
        )
        self.assertEqual(f"{signature:ida}", "01 24 24 06")


class TestArmv7RelocationFixture(OperandFixtureIntegrationTest):
    """Exercise ARMv7 A32 address relocations and stable literals."""

    _fixture_parts = ("arm", "armv7", "armv7_relocations.o")
    _instructions = (
        (
            0x0,
            bytes.fromhex("18 00 00 E3 00 00 40 E3"),
            "MOV",
            True,
            "? ? ? ? ? ? ? ?",
        ),
        (0x8, bytes.fromhex("01 00 00 EB"), "BL", None, "? ? ? ?"),
        (0xC, bytes.fromhex("07 10 A0 E3"), "MOV", False, "07 10 A0 E3"),
    )

    def test_default_policy_wildcards_armv7_address_relocations(self):
        self.assertEqual(idaapi.ph_get_id(), idaapi.PLFM_ARM)
        self.assertFalse(idaapi.inf_is_be())

        for (
            ea,
            expected_bytes,
            mnemonic,
            expected_offset,
            expected_signature,
        ) in self._instructions:
            instruction = self._decode_instruction(ea, expected_bytes, mnemonic)
            if expected_offset is None:
                self.assertTrue(any(op.type == idaapi.o_near for op in instruction))
            else:
                immediate = next(op for op in instruction if op.type == idaapi.o_imm)
                self.assertEqual(
                    bool(idaapi.is_off(idaapi.get_flags(ea), immediate.n)),
                    expected_offset,
                )
            self.assertEqual(
                f"{self._signature_for_instruction(ea, instruction):ida}",
                expected_signature,
            )


class TestAArch64RelocationFixture(OperandFixtureIntegrationTest):
    """Exercise AArch64 page, low-address, and call relocations."""

    _fixture_parts = ("arm", "aarch64", "aarch64_relocations.o")
    _instructions = (
        (
            0x0,
            bytes.fromhex("00 00 00 90 00 60 00 91"),
            "ADRL",
            True,
            "? ? ? ? ? ? ? ?",
        ),
        (0x8, bytes.fromhex("03 00 00 94"), "BL", None, "? ? ? ?"),
        (0xC, bytes.fromhex("E1 00 80 52"), "MOV", False, "E1 00 80 52"),
    )

    def test_default_policy_wildcards_aarch64_address_relocations(self):
        self.assertEqual(idaapi.ph_get_id(), idaapi.PLFM_ARM)
        self.assertFalse(idaapi.inf_is_be())

        for (
            ea,
            expected_bytes,
            mnemonic,
            expected_offset,
            expected_signature,
        ) in self._instructions:
            instruction = self._decode_instruction(ea, expected_bytes, mnemonic)
            if expected_offset is None:
                self.assertTrue(any(op.type == idaapi.o_near for op in instruction))
            else:
                immediate = next(op for op in instruction if op.type == idaapi.o_imm)
                self.assertEqual(
                    bool(idaapi.is_off(idaapi.get_flags(ea), immediate.n)),
                    expected_offset,
                )
            self.assertEqual(
                f"{self._signature_for_instruction(ea, instruction):ida}",
                expected_signature,
            )


class TestAArch64StructOffsetFixture(OperandFixtureIntegrationTest):
    """Issue #97: opt-in AArch64 struct-offset and register-field wildcards."""

    _fixture_parts = ("arm", "aarch64", "aarch64_struct_offsets.o")
    # (offset, bytes, mnemonic, default, struct-only, registers-only, both)
    _instructions = (
        (0x00, "03 80 8A D2", "MOV", "03 80 8A D2", "? ? ? D2", "? 80 8A D2", "? ? ? D2"),
        (0x04, "18 00 03 8B", "ADD", "18 00 03 8B", "18 00 03 8B", "? ? ? 8B", "? ? ? 8B"),
        (0x08, "13 4B 40 B9", "LDR", "13 4B 40 B9", "13 ? ? B9", "? ? 40 B9", "? ? ? B9"),
        (0x0C, "7F 06 00 31", "CMN", "7F 06 00 31", "7F 06 00 31", "? ? 00 31", "? ? 00 31"),
        (0x10, "1A 30 6A F9", "LDR", "1A 30 6A F9", "1A ? ? F9", "? ? 6A F9", "? ? ? F9"),
        (0x14, "F3 53 01 A9", "STP", "F3 53 01 A9", "F3 53 01 A9", "? ? 01 A9", "? ? 01 A9"),
        (0x18, "15 5B 02 A9", "STP", "15 5B 02 A9", "15 ? ? A9", "? ? 02 A9", "? ? ? A9"),
        (0x1C, "F4 03 01 2A", "MOV", "F4 03 01 2A", "F4 03 01 2A", "? ? ? 2A", "? ? ? 2A"),
        (0x20, "C0 03 5F D6", "RET", "C0 03 5F D6", "C0 03 5F D6", "C0 03 5F D6", "C0 03 5F D6"),
    )

    def _signatures(self, struct_offsets, register_fields):
        policy = dataclasses.replace(
            sigmaker.WildcardPolicy.for_arm(),
            aarch64_struct_offsets=struct_offsets,
            aarch64_register_fields=register_fields,
        )
        base = idaapi.get_name_ea(idaapi.BADADDR, "sigmaker_aarch64_struct_offsets")
        self.assertNotEqual(base, idaapi.BADADDR)
        out = []
        with sigmaker.WildcardPolicy.use(policy):
            for offset, raw, mnemonic, *_ in self._instructions:
                ea = base + offset
                instruction = self._decode_instruction(
                    ea, bytes.fromhex(raw), mnemonic
                )
                out.append(f"{self._signature_for_instruction(ea, instruction):ida}")
        return out

    def test_database_is_aarch64(self):
        self.assertEqual(idaapi.ph_get_id(), idaapi.PLFM_ARM)
        self.assertTrue(idaapi.inf_is_64bit())

    def test_default_policy_is_unchanged(self):
        self.assertEqual(
            self._signatures(False, False), [row[3] for row in self._instructions]
        )

    def test_instruction_group_aarch64_fields(self):
        base = idaapi.get_name_ea(idaapi.BADADDR, "sigmaker_aarch64_struct_offsets")
        mov, add, load = sigmaker._instruction_groups(base, 12)
        self.assertEqual((mov.mode, mov.mnemonic.upper()), ("AArch64", "MOV"))
        self.assertEqual(mov.spans, ((0,), (0, 1, 2)))
        self.assertEqual(add.spans, ((4,), (4, 5), (6,)))
        self.assertEqual(load.spans, ((8,), (8, 9, 10)))

    def test_struct_offsets_only(self):
        self.assertEqual(
            self._signatures(True, False), [row[4] for row in self._instructions]
        )

    def test_register_fields_only(self):
        self.assertEqual(
            self._signatures(False, True), [row[5] for row in self._instructions]
        )

    def test_both_flags(self):
        self.assertEqual(
            self._signatures(True, True), [row[6] for row in self._instructions]
        )


class TestCrossBuildFixture(OpenedFixtureIntegrationTest):
    """Issue #100: cross-build signature for the issue #97 function."""

    _fixture_parts = ("arm", "aarch64", "aarch64_cross_build.o")
    # Two older builds of the function, pasted the way IDA lists them.
    _PASTED = """\
83 14 00 34                     CBZ             W3, locret_CF1AE0
FD 7B B6 A9                     STP             X29, X30, [SP,#var_A0]!
FD 03 00 91                     MOV             X29, SP
F7 63 03 A9                     STP             X23, X24, [SP,#0xA0+var_70]
F7 03 03 2A                     MOV             W23, W3
03 60 8A D2                     MOV             X3, #0x5300
18 00 03 8B                     ADD             X24, X0, X3
F3 53 01 A9                     STP             X19, X20, [SP,#0xA0+var_90]
F4 03 01 2A                     MOV             W20, W1
F5 5B 02 A9                     STP             X21, X22, [SP,#0xA0+var_80]
F6 03 00 AA                     MOV             X22, X0
F9 6B 04 A9                     STP             X25, X26, [SP,#0xA0+var_60]
F9 03 02 AA                     MOV             X25, X2
13 1B 40 B9                     LDR             W19, [X24,#0x18]
7F 06 00 31                     CMN             W19, #1
E0 01 00 54                     B.EQ            loc_CF18C8
03 98 69 F9                     LDR             X3, [X0,#0x5330]
04 00 00 14                     B               loc_CF18A4

43 14 00 34                     CBZ             W3, locret_D624E8
FD 7B B6 A9                     STP             X29, X30, [SP,#var_A0]!
FD 03 00 91                     MOV             X29, SP
F7 63 03 A9                     STP             X23, X24, [SP,#0xA0+var_70]
F7 03 03 2A                     MOV             W23, W3
F9 6B 04 A9                     STP             X25, X26, [SP,#0xA0+var_60]
F9 03 02 AA                     MOV             X25, X2
02 7A 8A D2                     MOV             X2, #0x53D0
18 00 02 8B                     ADD             X24, X0, X2
F3 53 01 A9                     STP             X19, X20, [SP,#0xA0+var_90]
F4 03 01 2A                     MOV             W20, W1
F5 5B 02 A9                     STP             X21, X22, [SP,#0xA0+var_80]
F6 03 00 AA                     MOV             X22, X0
13 1B 40 B9                     LDR             W19, [X24,#0x18]
7F 06 00 31                     CMN             W19, #1
E0 01 00 54                     B.EQ            loc_D622D0
03 00 6A F9                     LDR             X3, [X0,#0x5400]
04 00 00 14                     B               loc_D622AC
"""
    _HAND_SIG = (
        "? ? ? 34 FD 7B B6 A9 FD 03 00 91 F7 63 03 A9 F7 03 03 2A "
        + " ".join(["?"] * 32)
        + " 13 ? ? B9 7F 06 00 31 E0 01 00 54 ? ? ? F9 04 00 00 14"
    )

    def _cfg(self):
        return sigmaker.SigMakerConfig.quick_defaults()

    def _target(self):
        ea = idaapi.get_name_ea(idaapi.BADADDR, "sigmaker_cross_build_target")
        self.assertNotEqual(ea, idaapi.BADADDR)
        return ea

    def _builds(self):
        builds = sigmaker.CrossBuildText.parse(self._PASTED)
        self.assertEqual([len(b) for b in builds], [72, 72])
        return builds

    def test_database_is_aarch64(self):
        self.assertTrue(sigmaker.CrossBuildSignatureMaker.supported())

    def test_function_holds_its_branch_targets(self):
        pfn = idaapi.get_func(self._target())
        self.assertEqual(pfn.end_ea - pfn.start_ea, 0x294)

    def test_full_merge_reproduces_the_hand_built_signature(self):
        # The default single-build rules wildcard branches whole; the merge
        # keeps the two in-function branches that are identical in every
        # build exact and narrows the changed CBZ to its displacement.
        pfn = idaapi.get_func(self._target())
        start = pfn.start_ea
        merge = sigmaker.CrossBuildMerge.aarch64(
            idaapi.get_bytes(start, 72), self._builds()
        )
        extra = sigmaker.CrossBuildSignatureMaker._single_build_wildcards(
            pfn, merge, self._cfg()
        )
        self.assertEqual(f"{merge.signature(None, extra):ida}", self._HAND_SIG)
        self.assertEqual(
            [str(m) for m in sigmaker.SignatureSearcher.find_all(self._HAND_SIG)],
            [hex(start)],
        )

    def test_grows_past_the_decoy_to_a_unique_signature(self):
        start = self._target()
        result = sigmaker.CrossBuildSignatureMaker().make(
            start + 0x10, self._builds(), self._cfg()
        )
        self.assertTrue(result.unique)
        self.assertEqual(int(result.address), start)
        # The first 5 instructions also start the decoy, and the moved run
        # after them is all wildcards, so the signature has to reach the
        # LDR W19 slot: 14 instructions, 56 bytes.
        self.assertEqual(
            f"{result.signature:ida}", " ".join(self._HAND_SIG.split()[:56])
        )
        self.assertEqual(
            [str(m) for m in sigmaker.SignatureSearcher.find_all(
                f"{result.signature:ida}"
            )],
            [hex(start)],
        )
        lines = result.report_lines(self._cfg())
        self.assertIn("pasted build 1: matches at +0x0", lines[3])
        self.assertIn("pasted build 2: matches at +0x0", lines[4])
        self.assertEqual(lines[5], "  this database: unique (1 match)")

    def test_decoy_alone_is_not_unique_on_the_shared_prefix(self):
        prefix = " ".join(self._HAND_SIG.split()[:20])
        decoy = idaapi.get_name_ea(idaapi.BADADDR, "sigmaker_cross_build_decoy")
        self.assertEqual(
            sorted(int(m) for m in sigmaker.SignatureSearcher.find_all(prefix)),
            sorted([self._target(), decoy]),
        )


class TestMipsHi16Lo16Fixture(OperandFixtureIntegrationTest):
    """Exercise MIPS relocation operand metadata with a controlled ELF object."""

    _fixture_parts = ("mips", "hi16_lo16.o")
    _instructions = (
        (0x0, bytes.fromhex("01 00 02 3C"), "LUI", "%HI", "? ? 02 3C"),
        (0x8, bytes.fromhex("24 00 42 24"), "ADDIU", "%LO", "? ? 42 24"),
    )

    def test_default_policy_wildcards_only_relocated_mips_halfwords(self):
        self.assertEqual(idaapi.ph_get_id(), idaapi.PLFM_MIPS)
        self.assertFalse(idaapi.inf_is_be())

        for ea, expected_bytes, mnemonic, relocation, expected_signature in self._instructions:
            instruction = idaapi.insn_t()
            self.assertEqual(idaapi.decode_insn(instruction, ea), 4)
            self.assertEqual(idaapi.get_bytes(ea, instruction.size), expected_bytes)

            disassembly = idaapi.tag_remove(idaapi.generate_disasm_line(ea, 0) or "").upper()
            self.assertIn(mnemonic, disassembly)
            self.assertIn(relocation, disassembly)

            immediate = next(op for op in instruction if op.type == idaapi.o_imm)
            self.assertTrue(idaapi.is_off(idaapi.get_flags(ea), immediate.n))
            self.assertEqual(
                f"{self._signature_for_instruction(ea, instruction):ida}",
                expected_signature,
            )


class TestMipsExternalExecutableAcceptance(CoveredIntegrationTest):
    """Exercise the optional, pinned MIPS executable pair from misc-binaries."""

    _fixture_env = "SIGMAKER_MIPS_ACCEPTANCE_DIR"
    _fixtures = (
        ("netcat-mipsel32-dynamic-debian-squeeze", False),
        ("netcat-mips32-dynamic-debian-squeeze", True),
    )

    def _fixture_dir(self):
        path = os.environ.get(self._fixture_env)
        if not path:
            self.skipTest(f"Set {self._fixture_env} to run external MIPS acceptance")
        fixture_dir = pathlib.Path(path)
        missing = [name for name, _ in self._fixtures if not (fixture_dir / name).is_file()]
        if missing:
            self.skipTest(f"Missing external MIPS fixtures: {', '.join(missing)}")
        return fixture_dir

    def _first_relocated_instruction(self):
        ea = idaapi.inf_get_min_ea()
        end_ea = idaapi.inf_get_max_ea()
        while ea < end_ea:
            instruction = idaapi.insn_t()
            size = idaapi.decode_insn(instruction, ea)
            if size <= 0:
                ea += 1
                continue
            flags = idaapi.get_flags(ea)
            has_relocated_halfword = any(
                op.type in (idaapi.o_imm, idaapi.o_displ)
                and idaapi.is_off(flags, op.n)
                for op in instruction
            )
            if idaapi.is_code(flags) and has_relocated_halfword:
                return ea, instruction
            ea += size
        self.fail("No relocated MIPS immediate/displacement instruction found")

    def test_external_executables_keep_non_relocated_instruction_bytes(self):
        fixture_dir = self._fixture_dir()
        for name, expected_big_endian in self._fixtures:
            with tempfile.TemporaryDirectory() as tempdir:
                database_path = pathlib.Path(tempdir) / name
                shutil.copy(fixture_dir / name, database_path)
                self.assertEqual(idapro.open_database(str(database_path), True), 0)
                try:
                    idaapi.auto_wait()
                    self.assertEqual(idaapi.ph_get_id(), idaapi.PLFM_MIPS)
                    self.assertEqual(idaapi.inf_is_be(), expected_big_endian)

                    ea, instruction = self._first_relocated_instruction()
                    signature = sigmaker.Signature()
                    sigmaker.InstructionProcessor(
                        sigmaker.OperandProcessor()
                    ).append_instruction_to_sig(
                        signature,
                        ea,
                        instruction,
                        wildcard_operands=True,
                        wildcard_optimized=True,
                    )
                    wildcard_indices = [
                        index for index, byte in enumerate(signature) if byte.is_wildcard
                    ]
                    expected_indices = [2, 3] if expected_big_endian else [0, 1]
                    self.assertEqual(wildcard_indices, expected_indices)
                finally:
                    idapro.close_database()


if __name__ == "__main__":
    unittest.main()
