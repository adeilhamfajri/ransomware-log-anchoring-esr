"""Compare a fresh run with the published results.

Usage:
    python compare_results.py <published_dir> <fresh_dir>

Every CSV present in both folders is compared column by column. Numeric columns must agree
to within 1e-9 (relative) unless the column is a wall-clock timing, which depends on the
machine and is only reported. Exit status 1 if any non-timing value differs.
"""
import sys
from pathlib import Path

import numpy as np
import pandas as pd

PUB, NEW = Path(sys.argv[1]), Path(sys.argv[2])
TIMING = ("_ms", "_us", "_s_per", "build_s", "host_trees_s", "global_root_s", "verify", "per_sec", "throughput", "time")

bad = 0
for f in sorted(NEW.glob("*.csv")):
    p = PUB / f.name
    if not p.exists():
        continue
    a, b = pd.read_csv(p), pd.read_csv(f)
    if a.shape != b.shape or list(a.columns) != list(b.columns):
        print(f"{f.name}: DIFFERENT SHAPE {a.shape} vs {b.shape}"); bad += 1; continue
    diffs, timing = [], []
    for c in a.columns:
        x, y = a[c], b[c]
        if pd.api.types.is_numeric_dtype(x) and pd.api.types.is_numeric_dtype(y):
            ok = np.allclose(x.to_numpy(float), y.to_numpy(float), rtol=1e-9, atol=1e-12, equal_nan=True)
        else:
            ok = x.astype(str).equals(y.astype(str))
        if not ok:
            (timing if any(t in c.lower() for t in TIMING) else diffs).append(c)
    if diffs:
        bad += 1
        print(f"{f.name}: DIFFERS in {diffs}")
    else:
        note = f" (timing columns differ, as expected: {timing})" if timing else ""
        print(f"{f.name}: identical{note}")
print("RESULT:", "all reproduced" if bad == 0 else f"{bad} file(s) differ")
sys.exit(1 if bad else 0)
