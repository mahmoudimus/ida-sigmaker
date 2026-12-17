"""Run the pinned ida-pro-mcp signature tests against the CI engine artifact."""

import shutil
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import idapro
import ida_auto


def main(upstream: Path, artifact: Path) -> None:
    with TemporaryDirectory() as tmp:
        work = Path(tmp)
        package = work / "ida_pro_mcp"
        shutil.copytree(
            upstream / "src" / package.name, package, ignore=shutil.ignore_patterns("__pycache__")
        )
        target = package / "ida_mcp" / "_sigmaker.py"
        shutil.copyfile(artifact, target)
        sys.path.insert(0, str(work))

        for fixture, expected in (("crackme03.elf", 14), ("typed_fixture.elf", 9)):
            binary = shutil.copyfile(upstream / "tests" / fixture, work / fixture)
            if idapro.open_database(str(binary), True) != 0:
                raise RuntimeError(f"Could not open {fixture}")
            try:
                ida_auto.auto_wait()
                from ida_pro_mcp.ida_mcp import api_sigmaker, framework
                from ida_pro_mcp.ida_mcp.tests import test_api_sigmaker  # noqa: F401

                loaded = Path(api_sigmaker._sm.__file__).resolve()
                if loaded != target.resolve() or loaded.read_bytes() != artifact.read_bytes():
                    raise RuntimeError(f"Unexpected engine loaded from {loaded}")

                print(f"Running upstream api_sigmaker tests on {fixture}", flush=True)
                results = framework.run_tests(category="api_sigmaker")
                if results.failed or results.skipped or results.passed != expected:
                    raise RuntimeError(
                        f"{fixture} expected {expected} passes, got {results.passed} passed, "
                        f"{results.failed} failed, {results.skipped} skipped"
                    )
            finally:
                idapro.close_database()


if __name__ == "__main__":
    main(*map(Path, sys.argv[1:]))
