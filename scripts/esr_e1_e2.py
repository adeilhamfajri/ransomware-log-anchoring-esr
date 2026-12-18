"""E1 (Monte Carlo over DFIR Report TTRs) and E2 (APT29 replay) for the SINERGI 2026 paper.

Usage:
    python esr_e1_e2.py <folder with hb_apt29_day1_labels.csv.gz and hb_apt29_day2_labels.csv.gz>

Inputs:
    dfir_ransomware_cases.csv  (next to this script)
    hb_apt29_day{1,2}_labels.csv.gz  (Hayabusa v4.5.2 labels; columns ts, high_value)
Outputs (next to this script): e1_esr_by_interval.csv, e2_late_stage_esr.csv, fig_esr_vs_interval.png
"""
import sys
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from matplotlib.ticker import FixedFormatter, FixedLocator, NullLocator

HERE = Path(__file__).resolve().parent
LABELS = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE
rng = np.random.default_rng(20261213)
DELTAS = {"10 s": 10, "1 min": 60, "5 min": 300, "15 min": 900, "1 h": 3600, "6 h": 21600, "24 h": 86400}
LS = {"TSA/Besu (2 s)": 2, "public chain (15 s)": 15, "finality (60 s)": 60}

# ---------- E1 ----------
cases = pd.read_csv(HERE / "dfir_ransomware_cases.csv")
T = cases.loc[cases.ransomware_deployed & cases.ttr_h.notna(), "ttr_h"].values * 3600.0
rows = []
for dn, d in DELTAS.items():
    for ln, L in LS.items():
        phase = rng.uniform(0, d, size=(len(T), 2000))
        lost = np.minimum(L + np.mod(T[:, None] - L - phase, d), T[:, None])
        agg = 1 - lost / T[:, None]
        rec = dict(delta=dn, delta_s=d, latency=ln, L_s=L,
                   agg_esr_median_case=np.median(agg.mean(1)),
                   agg_esr_p10_case=np.quantile(agg.mean(1), 0.10),
                   agg_esr_min_case=agg.mean(1).min())
        for Wm in (15, 60, 240):
            late = np.clip(1 - lost / np.minimum(Wm * 60.0, T)[:, None], 0, 1)
            rec[f"late{Wm}_esr_mean"] = late.mean()
            rec[f"late{Wm}_p_total_loss"] = (late == 0).mean()
        rows.append(rec)
e1 = pd.DataFrame(rows)
e1.to_csv(HERE / "e1_esr_by_interval.csv", index=False)

# ---------- E2 ----------
rows2 = []
for day in ("day1", "day2"):
    lab = pd.read_csv(LABELS / f"hb_apt29_{day}_labels.csv.gz", usecols=["ts", "high_value"])
    lab["ts"] = pd.to_datetime(lab.ts, utc=True, format="ISO8601")
    t0 = lab.ts.min()
    hv = np.sort((lab.loc[lab.high_value, "ts"] - t0).dt.total_seconds().values)
    end = (lab.ts.max() - t0).total_seconds()
    for Wm in (5, 15):
        Ws = Wm * 60.0
        tclear = np.arange(Ws, end + 30, 15.0)
        n_win = np.searchsorted(hv, tclear, "left") - np.searchsorted(hv, tclear - Ws, "left")
        ok = n_win > 0
        tclear, n_win = tclear[ok], n_win[ok]
        for dn, d in DELTAS.items():
            if d > 3600:
                continue
            phases = (np.arange(64) + 0.5) / 64 * d
            for ln, L in LS.items():
                bstar = phases[None, :] + np.floor((tclear[:, None] - L - phases[None, :]) / d) * d
                surv = (np.searchsorted(hv, np.minimum(bstar, tclear[:, None]), "right")
                        - np.searchsorted(hv, tclear - Ws, "left")[:, None])
                esr = np.clip(surv, 0, None) / n_win[:, None]
                rows2.append(dict(day=day, W_min=Wm, delta=dn, delta_s=d, latency=ln, L_s=L,
                                  n_injections=len(tclear), esr_mean=esr.mean(),
                                  esr_p10_injection=np.quantile(esr.mean(1), 0.10), esr_worst=esr.min(),
                                  uniform_prediction=max(0.0, 1 - (L + d / 2) / Ws)))
e2 = pd.DataFrame(rows2)
e2.to_csv(HERE / "e2_late_stage_esr.csv", index=False)

# ---------- figure ----------
plt.rcParams.update({"font.size": 9, "axes.labelsize": 9, "axes.titlesize": 9, "legend.fontsize": 8,
                     "xtick.labelsize": 7, "ytick.labelsize": 7, "axes.spines.top": False,
                     "axes.spines.right": False, "legend.frameon": False, "axes.titlelocation": "left",
                     "savefig.dpi": 400, "savefig.bbox": "tight"})
TL = {10: "10 s", 60: "1 min", 300: "5 min", 900: "15 min", 3600: "1 h", 21600: "6 h", 86400: "24 h"}


def xticks(ax, keys):
    ax.set_xscale("log")
    ax.xaxis.set_major_locator(FixedLocator(keys))
    ax.xaxis.set_major_formatter(FixedFormatter([TL[k] for k in keys]))
    ax.xaxis.set_minor_locator(NullLocator())
    ax.tick_params(axis="x", labelrotation=35)


p1 = e1[e1.L_s == 15].sort_values("delta_s")
p2 = e2[(e2.L_s == 15) & (e2.W_min == 15)].sort_values("delta_s")
fig, (a, b) = plt.subplots(1, 2, figsize=(7.2, 2.9))
a.plot(p1.delta_s, p1.agg_esr_median_case, "-o", color="#1B4F72", ms=3.5, lw=1.6, label="whole intrusion")
for Wm, c, m in zip((240, 60, 15), ["#7F8C8D", "#AF601A", "#7B241C"], ["s", "^", "D"]):
    a.plot(p1.delta_s, p1[f"late{Wm}_esr_mean"], "-", marker=m, color=c, ms=3.5, lw=1.2, label=f"last {Wm} min")
xticks(a, list(TL))
a.set_ylim(-0.03, 1.03)
a.set_xlabel("Anchoring interval Δ")
a.set_ylabel("Evidence survival rate (ESR)")
a.set_title("Whole-intrusion ESR hides late-stage loss")
a.legend(loc="lower left", handlelength=1.6)
a.text(-0.18, 1.02, "a", transform=a.transAxes, fontweight="bold", fontsize=10)
for day, c, mk in (("day1", "#1B4F72", "o"), ("day2", "#7B241C", "s")):
    d = p2[p2.day == day]
    lab = f"APT29 day {day[-1]}"
    b.plot(d.delta_s, d.esr_mean, "-", marker=mk, color=c, ms=3.5, lw=1.4, label=f"{lab}, mean")
    b.plot(d.delta_s, d.esr_p10_injection, ":", marker=mk, mfc="white", color=c, ms=3.5, lw=1.2,
           label=f"{lab}, 10th pct")
u = p2[p2.day == "day1"]
b.plot(u.delta_s, u.uniform_prediction, "--", color="#6B6B6B", lw=1.0, label="uniform-event model")
xticks(b, [10, 60, 300, 900, 3600])
b.set_xlim(7, 5000)
b.set_ylim(-0.03, 1.03)
b.set_xlabel("Anchoring interval Δ")
b.set_ylabel("ESR, last 15 min")
b.set_title("Bursty attacks widen the worst case")
b.legend(loc="lower left", fontsize=7, handlelength=2.0)
b.text(-0.18, 1.02, "b", transform=b.transAxes, fontweight="bold", fontsize=10)
fig.tight_layout()
fig.savefig(HERE / "fig_esr_vs_interval.png")
