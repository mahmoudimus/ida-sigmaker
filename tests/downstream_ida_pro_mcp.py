"""Exercise pinned ida-pro-mcp and SigDrift consumers against the CI engine artifact."""

import shutil
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import idapro
import ida_auto


def smoke_sigdrift(symbol: str, engine: Path) -> None:
    import idc

    # Import the batch helpers without asking them to load a batch config.
    idc.ARGV = ["siggen_batch.py"]
    import siggen_batch as batch
    import offsetgen_batch as offsets
    import sigmaker

    if Path(sigmaker.__file__).resolve() != engine.resolve():
        raise RuntimeError(f"SigDrift loaded {sigmaker.__file__} instead of {engine}")

    config = batch.SigMakerConfig(
        output_format=batch.SignatureType.IDA,
        wildcard_operands=True,
        continue_outside_of_function=False,
        wildcard_optimized=True,
        ask_longer_signature=False,
    )
    generate = batch.generate_signature_for_function
    direct = generate(symbol, "direct", config)
    refs = generate(symbol, "xref", config)
    both = generate(symbol, "both", config)
    if not (
        direct.get("signature")
        and refs.get("signatures")
        and all(ref.get("signature") for ref in refs["signatures"])
        and both.get("direct", {}).get("signature") == direct["signature"]
        and both.get("xrefs") == refs["signatures"]
    ):
        raise RuntimeError(f"SigDrift failed for {symbol}: {direct}, {refs}, {both}")

    if symbol == "check_pw":
        # crackme03 main loads a string with a RIP-relative LEA at 0x1266.
        anchor = dict(
            ea=0x1266,
            func_ea=idc.get_name_ea_simple("main"),
            slot_offset=3,
            slot_width=4,
            tier="A",
        )
        expected = 0xD97
        capture = offsets.generate_signature_for_anchor
        row, error = capture(anchor, expected, config)
        if error or not row or not row["pattern"] or row["captured_offset"] != expected:
            raise RuntimeError(f"SigDrift offset capture failed: {row}, {error}")
        row, error = capture(anchor, expected + 1, config)
        if row or not (error or "").startswith("captured_offset_mismatch"):
            raise RuntimeError(f"SigDrift accepted an incorrect offset: {row}, {error}")
    print(f"SigDrift passed for {symbol}", flush=True)


def main(upstream: Path, artifact: Path, scripts: Path) -> None:
    with TemporaryDirectory() as tmp:
        work = Path(tmp)
        package = work / "ida_pro_mcp"
        shutil.copytree(
            upstream / "src" / package.name,
            package,
            ignore=shutil.ignore_patterns("__pycache__"),
        )
        target = package / "ida_mcp" / "_sigmaker.py"
        shutil.copyfile(artifact, target)
        engine = work / "sigmaker.py"
        shutil.copyfile(artifact, engine)
        sys.path[:0] = [str(work), str(scripts)]

        for fixture, expected, symbol in (
            ("crackme03.elf", 14, "check_pw"),
            ("typed_fixture.elf", 9, "sum_point"),
        ):
            binary = shutil.copyfile(upstream / "tests" / fixture, work / fixture)
            if idapro.open_database(str(binary), True) != 0:
                raise RuntimeError(f"Could not open {fixture}")
            try:
                ida_auto.auto_wait()
                from ida_pro_mcp.ida_mcp import api_sigmaker, framework
                from ida_pro_mcp.ida_mcp.tests import test_api_sigmaker  # noqa: F401

                loaded = Path(api_sigmaker._sm.__file__).resolve()
                if (
                    loaded != target.resolve()
                    or loaded.read_bytes() != artifact.read_bytes()
                ):
                    raise RuntimeError(f"Unexpected engine loaded from {loaded}")

                print(f"Running upstream api_sigmaker tests on {fixture}", flush=True)
                results = framework.run_tests(category="api_sigmaker")
                if results.failed or results.skipped or results.passed != expected:
                    raise RuntimeError(
                        f"{fixture} expected {expected} passes, got {results.passed} passed, "
                        f"{results.failed} failed, {results.skipped} skipped"
                    )
                smoke_sigdrift(symbol, engine)
            finally:
                idapro.close_database()


if __name__ == "__main__":
    main(*map(Path, sys.argv[1:]))
