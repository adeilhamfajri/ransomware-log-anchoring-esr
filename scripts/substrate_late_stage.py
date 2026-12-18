"""Late-stage ESR_AV per anchoring substrate (Table 8) and the Table 5 summary.

Usage:
    python substrate_late_stage.py <labels_dir> <out_dir>

<labels_dir> must hold the Hayabusa label files and dfir_ransomware_cases.csv, as for
revision_analyses.py. <out_dir> must already hold r3_replay_esr.csv from revision_analyses.py.

Outputs (in <out_dir>):
    r9_substrates_esr_av.csv   per trace, window, substrate and interval
    r9_substrates_summary.csv  mean over traces (Table 8)
    r3_summary_L15.csv         mean / min / max of mean, 10th percentile and worst ESR_AV at L = 15 s (Table 5)

The helper functions (load, hv_times, esr_grid, summarise) are taken from revision_analyses.py
without change: the part of that file before its first analysis block is executed here.
"""
import sys
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
LAB, OUT = Path(sys.argv[1]), Path(sys.argv[2])

src = (HERE / "revision_analyses.py").read_text(encoding="utf-8")
head = src.split("# ---------------- R1")[0]
head = head.replace(
    "LAB = Path(sys.argv[1]); OUT = Path(sys.argv[2]); OUT.mkdir(parents=True, exist_ok=True)",
    f"LAB = Path({str(LAB)!r}); OUT = Path({str(OUT)!r})",
)
ns = {}
exec(head, ns)
DATA, hv_times, esr_grid, summarise, FAMILY = ns["DATA"], ns["hv_times"], ns["esr_grid"], ns["summarise"], ns["FAMILY"]

# name, commit latency L (s), what the substrate proves
SUBS = [("Remote collector only", 0.0, "availability"),
        ("RFC 3161 TSA (local)", 0.0077, "verifiable"),
        ("Base L2, inclusion", 2.0, "verifiable"),
        ("Ethereum L1, inclusion", 12.0, "verifiable"),
        ("Ethereum L1, finality", 768.0, "verifiable"),
        ("Besu QBFT", 2.0, "verifiable")]

rows = []
for n in FAMILY:
    d = DATA[n]
    t, _ = hv_times(d)
    end = d.t.max()
    if len(t) < 10:          # traces with fewer than 10 high-value events are excluded
        continue
    grp = "APT29" if n.startswith("apt29") else "ransomware"
    for Wm in (5, 15):
        if (Wm == 15 and end < 1200) or end + 30 < Wm * 60:
            continue
        for sname, L, kind in SUBS:
            for dl, dd in (("10 s", 10), ("1 min", 60)):
                tc, av, v = esr_grid(t, np.ones_like(t), end, Wm * 60.0, dd, L)
                rows.append(dict(group=grp, dataset=n, W_min=Wm, substrate=sname, L_s=L, delta=dl, **summarise(av)))

S = pd.DataFrame(rows)
S.to_csv(OUT / "r9_substrates_esr_av.csv", index=False)
P = S.groupby(["substrate", "L_s", "group", "W_min", "delta"], sort=False)[["esr_mean", "esr_p10"]].mean().reset_index()
P.to_csv(OUT / "r9_substrates_summary.csv", index=False)
print(P[P.delta == "1 min"].round(3).to_string())

r3 = pd.read_csv(OUT / "r3_replay_esr.csv")
r3["group"] = np.where(r3.dataset.str.startswith("apt29"), "APT29", "ransomware")
T = (r3[r3.L_s == 15].groupby(["group", "W_min", "delta_s"])[["esr_mean", "esr_p10", "esr_worst"]]
     .agg(["mean", "min", "max"]).round(3))
T.to_csv(OUT / "r3_summary_L15.csv")
