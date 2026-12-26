#!/usr/bin/env python3
"""Checks the performance promise: 100 MB of mixed logs on one thread in under
1.0 s with a peak RSS below 150 MB. Exits with 1 when the promise is broken.

Usage: cargo build --release --workspace --examples && cargo build --release && scripts/bench.py
"""
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "target/release/logs2llm")
GEN = os.path.join(ROOT, "target/release/examples/gen_log")
DATA = os.path.join(ROOT, "bench-data/mixed-100mb.log")
MAX_SECONDS, MAX_RSS_MB = 1.0, 150


def once():
    start = time.perf_counter()
    p = subprocess.Popen([BIN, "analyze", DATA, "-q"], stdout=subprocess.DEVNULL)
    _, status, usage = os.wait4(p.pid, 0)
    if status:
        sys.exit("logs2llm failed")
    # ru_maxrss is in KiB on Linux and in bytes on macOS.
    return time.perf_counter() - start, usage.ru_maxrss / (1 << 20 if sys.platform == "darwin" else 1 << 10)


os.makedirs(os.path.dirname(DATA), exist_ok=True)
with open(DATA, "wb") as f:
    subprocess.run([GEN, "100000000"], stdout=f, check=True)
runs = [once() for _ in range(5)]
seconds, rss = min(r[0] for r in runs), max(r[1] for r in runs)
print(f"{os.path.getsize(DATA) / 1e6:.0f} MB in {seconds:.2f} s (best of 5, slowest {max(r[0] for r in runs):.2f} s), peak RSS {rss:.0f} MB")
if seconds >= MAX_SECONDS or rss >= MAX_RSS_MB:
    sys.exit(f"over the limit of {MAX_SECONDS} s / {MAX_RSS_MB} MB")
