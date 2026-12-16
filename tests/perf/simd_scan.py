"""Compare native and Python fallback searches for absent patterns.

Build the extension in place, then run python tests/perf/simd_scan.py.
Times are descriptive. Only incorrect matches fail the benchmark.
"""

import pathlib
import random
import statistics
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]
from tests.unit_test_sigmaker import sigmaker as sm  # noqa: E402


def measure(data, pattern):
    buf = sm.InMemoryBuffer(pathlib.Path("unused"))
    buf._buffer = bytearray(data)
    buf._segments = [(0, 0, len(data))]
    scans = (
        sm.SignatureSearcher._find_all_nibble_fallback,
        sm.SignatureSearcher._find_all_simd,
    )
    elapsed = [[], []]
    for iteration in range(11):
        for index in ((0, 1) if iteration % 2 else (1, 0)):
            scan = scans[index]
            start = time.perf_counter()
            hits = scan(pattern, buf=buf)
            duration = time.perf_counter() - start
            if hits:
                raise AssertionError((pattern, index, hits))
            if iteration:
                elapsed[index].append(duration * 1000)
    return [statistics.median(samples) for samples in elapsed]


def main():
    native = sm._Speedups.current().module
    if native is None:
        raise SystemExit("Build the native extension before running this benchmark")
    padding = bytes(4 << 20)
    noise = random.Random(1).randbytes(len(padding))
    exact = "AB CD EF 11 22 33 44 55"
    print(f"Python {sys.version.split()[0]}, SIMD level {native.simd_best_level()}")
    print("Median ms per 4 MiB miss       Python     native")
    for label, data, pattern in (
        ("Zero padding", padding, exact),
        ("Random bytes", noise, exact),
        ("Random bytes, masked", noise, "AB CD ?? ?? ?? ?? 44 55"),
        ("Padding, repeated ends", padding, "00 CD EF 11 22 33 44 00"),
        ("Padding, long exact", padding, " ".join([exact] * 4)),
    ):
        fallback, simd = measure(data, pattern)
        print(f"{label:28} {fallback:8.3f}   {simd:8.3f}")


if __name__ == "__main__":
    main()
