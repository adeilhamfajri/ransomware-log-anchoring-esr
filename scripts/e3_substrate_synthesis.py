"""E3 synthesis: late-stage ESR per anchoring substrate (published commit latency) and daily cost scenarios.

Usage:
    python e3_substrate_synthesis.py <folder with hb_apt29_day1_labels.csv.gz and hb_apt29_day2_labels.csv.gz>

Outputs (next to this script): e3_substrate_late_stage_esr.csv, e3_cost_scenarios.csv
Commit latencies: measured locally (TSA) or from official documentation (Base, Ethereum, Besu, Fabric).
"""
import sys
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
LABELS = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE

SUBS = [
    ("(b) Remote syslog/SIEM forwarding", 0.0),
    ("(c) RFC 3161 TSA", 0.0077),
    ("(d1) Base L2, block inclusion", 2.0),
    ("(d2) Ethereum L1, block inclusion", 12.0),
    ("(d3) Ethereum L1, finality (2 epochs)", 768.0),
    ("(e1) Besu QBFT, blockperiod 2 s", 2.0),
    ("(e2) Fabric, BatchTimeout 2 s", 2.0),
]
rows = []
for day in ("day1", "day2"):
    lab = pd.read_csv(LABELS / f"hb_apt29_{day}_labels.csv.gz", usecols=["ts", "high_value"])
    lab["ts"] = pd.to_datetime(lab.ts, utc=True, format="ISO8601")
    t0 = lab.ts.min()
    hv = np.sort((lab.loc[lab.high_value, "ts"] - t0).dt.total_seconds().values)
    end = (lab.ts.max() - t0).total_seconds()
    Ws = 900.0
    tclear = np.arange(Ws, end + 30, 15.0)
    n_win = np.searchsorted(hv, tclear, "left") - np.searchsorted(hv, tclear - Ws, "left")
    ok = n_win > 0
    tclear, n_win = tclear[ok], n_win[ok]
    for name, L in SUBS:
        for dlab, d in (("10 s", 10), ("1 min", 60)):
            ph = (np.arange(64) + 0.5) / 64 * d
            bstar = ph[None, :] + np.floor((tclear[:, None] - L - ph[None, :]) / d) * d
            surv = (np.searchsorted(hv, np.minimum(bstar, tclear[:, None]), "right")
                    - np.searchsorted(hv, tclear - Ws, "left")[:, None])
            esr = np.clip(surv, 0, None) / n_win[:, None]
            rows.append(dict(substrate=name, L_s=L, day=day, delta=dlab,
                             late15_esr_mean=esr.mean(), late15_esr_p10=np.quantile(esr.mean(1), 0.1)))
(pd.DataFrame(rows).groupby(["substrate", "L_s", "delta"], sort=False)[["late15_esr_mean", "late15_esr_p10"]]
 .mean().reset_index().to_csv(HERE / "e3_substrate_late_stage_esr.csv", index=False))

GAS = 22280  # LOG0 anchor, measured with eth-tester / py-evm
scen = [("Base L2 at min base fee 0.005 gwei (L2 execution only)", 0.005), ("Ethereum L1 at 0.05 gwei", 0.05),
        ("Ethereum L1 at 0.5 gwei", 0.5), ("Ethereum L1 at 5 gwei", 5.0)]
cost = []
for dlab, d in (("10 s", 10), ("1 min", 60), ("5 min", 300), ("15 min", 900)):
    n = 86400 // d
    for sname, gw in scen:
        eth = n * GAS * gw * 1e-9
        cost.append(dict(delta=dlab, anchors_per_day=n, scenario=sname, gas_price_gwei=gw, eth_per_day=eth,
                         usd_per_day_at_2000=eth * 2000, usd_per_day_at_2500=eth * 2500))
pd.DataFrame(cost).to_csv(HERE / "e3_cost_scenarios.csv", index=False)
