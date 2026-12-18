"""Figures 1-3 of the manuscript.

Usage:
    python make_figures.py <results_dir> <dfir_cases_csv> <out_dir>

Figure 1 is a schematic (no data). Figure 2 uses the coded DFIR timelines. Figure 3 uses
e1_esr_by_interval.csv, r5_mc_bootstrap_phase.csv and r3_replay_esr.csv from <results_dir>.
Plain matplotlib; Arial is used when installed, otherwise matplotlib's default sans-serif.
"""
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from matplotlib.ticker import FixedFormatter, FixedLocator, NullLocator

RES, CASES, OUT = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
OUT.mkdir(parents=True, exist_ok=True)

plt.rcParams.update({
    "font.family": "sans-serif", "font.sans-serif": ["Arial", "Liberation Sans", "DejaVu Sans"],
    "font.size": 8, "axes.labelsize": 8, "axes.titlesize": 8, "legend.fontsize": 7,
    "xtick.labelsize": 7, "ytick.labelsize": 7, "axes.titleweight": "normal", "axes.titlelocation": "left",
    "axes.spines.top": False, "axes.spines.right": False, "xtick.direction": "out", "ytick.direction": "out",
    "legend.frameon": False, "savefig.dpi": 400, "savefig.bbox": "tight", "pdf.fonttype": 42, "ps.fonttype": 42,
})
CW = 3.05  # one journal column, inches


def panel_letter(ax, letter):
    ax.text(-0.18, 1.02, letter, transform=ax.transAxes, fontsize=9, fontweight="bold", va="bottom", ha="left")


# ---------------- Figure 1: anchoring timeline (schematic) ----------------
fig, ax = plt.subplots(figsize=(CW, 2.55))
rng = np.random.default_rng(5)
ev = np.sort(np.concatenate([rng.uniform(0.2, 10, 26), rng.normal(8.7, 0.3, 26)]))
ev = ev[(ev > 0.2) & (ev < 9.25)]
D, L, F, Lf, tc = 2.0, 0.55, 0.25, 1.6, 9.3
y = {"host": 3.0, "coll": 2.15, "agent": 1.3, "ledger": 0.45}
ax.vlines(ev, y["host"] - 0.22, y["host"] + 0.22, color="#1B4F72", lw=0.6)
ax.vlines(ev + F, y["coll"] - 0.18, y["coll"] + 0.18, color="#5D6D7E", lw=0.6)
bnds = np.arange(D, tc, D)
for b in bnds:
    ax.plot([b, b], [y["agent"] - 0.2, y["host"] + 0.25], color="#7F8C8D", lw=0.6, ls=":")
    if b + L <= tc:
        ax.annotate("", xy=(b + L, y["ledger"] + 0.12), xytext=(b, y["agent"] - 0.2),
                    arrowprops=dict(arrowstyle="->", color="#AF601A", lw=0.8))
        ax.plot([b + L], [y["ledger"] + 0.12], marker="s", color="#AF601A", ms=3)
        ax.plot([b + L, b + L + Lf], [y["ledger"] - 0.12] * 2, color="#7D3C98", lw=1.0)
        ax.plot([b + L + Lf], [y["ledger"] - 0.12], marker="D", color="#7D3C98", ms=2.6)
bstar = max(b for b in bnds if b + L <= tc)
ax.fill_between([bstar, tc], -0.1, 3.35, color="#C0392B", alpha=0.15, lw=0)
ax.plot([tc, tc], [-0.25, 3.35], color="#7B241C", lw=1.3)
for k, lab in (("host", "host log"), ("coll", "collector\n(copy, after F)"),
               ("agent", "anchoring\nagent (\u0394)"), ("ledger", "ledger\n(commit, final)")):
    ax.text(-0.25, y[k], lab, ha="right", va="center", fontsize=7)
ax.text(tc + 0.3, 2.2, "$t_c$: log\ncleared,\nagent\nstopped", fontsize=7, color="#7B241C", va="center")
ax.text((bstar + tc) / 2 - 0.2, 3.45, "unprovable tail", fontsize=7, color="#7B241C", ha="center", va="bottom")
ax.annotate("", xy=(4, 3.6), xytext=(2, 3.6), arrowprops=dict(arrowstyle="<->", color="#555555", lw=0.7))
ax.text(3, 3.67, "\u0394", fontsize=7, ha="center", va="bottom")
ax.text(bstar, -0.18, "$b^*$", fontsize=7, ha="center", va="top", color="#7F8C8D")
ax.text(2.0 + L / 2 + 0.05, 0.86, "L", fontsize=7, color="#AF601A", ha="left")
ax.text(2.0 + L + Lf / 2, 0.12, "finality", fontsize=7, color="#7D3C98", ha="center", va="top")
ax.set_xlim(-3.1, 11.9); ax.set_ylim(-0.45, 4.15); ax.set_yticks([]); ax.set_xticks([])
ax.set_xlabel("Time"); ax.spines["left"].set_visible(False)
fig.tight_layout(); fig.savefig(OUT / "fig1_anchoring_timeline.png"); plt.close(fig)

# ---------------- Figure 2: time to ransomware in the DFIR cases ----------------
cases = pd.read_csv(CASES)
d = cases[cases.ransomware_deployed & cases.ttr_h.notna()].sort_values("ttr_h").reset_index(drop=True)
yy = (np.arange(len(d)) + 1) / len(d)
fig, ax = plt.subplots(figsize=(CW, 2.2))
ax.step(d.ttr_h, yy, where="post", color="#1B4F72", lw=1.2)
cl = d.log_cleared == 1
ax.plot(d.ttr_h[~cl], yy[~cl], "o", ms=3, mfc="white", mec="#1B4F72", mew=0.8, label="no clearing reported")
ax.plot(d.ttr_h[cl], yy[cl], "D", ms=3.6, color="#7B241C", label="event logs cleared")
for h in (4, 24):
    ax.axvline(h, color="#7F8C8D", lw=0.7, ls=":")
ax.set_xscale("log"); ax.xaxis.set_major_locator(FixedLocator([0.25, 1, 4, 24, 168, 720]))
ax.xaxis.set_major_formatter(FixedFormatter(["15 min", "1 h", "4 h", "1 d", "1 wk", "30 d"]))
ax.xaxis.set_minor_locator(NullLocator())
ax.set_xlim(0.2, 1000); ax.set_ylim(0, 1.03)
ax.set_xlabel("Time to ransomware (log scale)"); ax.set_ylabel("Cumulative share of cases")
ax.legend(loc="lower right", fontsize=7, handletextpad=0.4)
fig.tight_layout(); fig.savefig(OUT / "fig2_dfir_ttr.png"); plt.close(fig)

# ---------------- Figure 3: ESR versus anchoring interval ----------------
e1 = pd.read_csv(RES / "e1_esr_by_interval.csv"); e1 = e1[e1.L_s == 15].sort_values("delta_s")
ph = pd.read_csv(RES / "r5_mc_bootstrap_phase.csv")
ph["delta_s"] = ph.delta.map({"10 s": 10, "1 min": 60, "5 min": 300, "15 min": 900, "1 h": 3600})
ph = ph.sort_values("delta_s")
r3 = pd.read_csv(RES / "r3_replay_esr.csv"); r3 = r3[r3.L_s == 15]
r3["group"] = np.where(r3.dataset.str.startswith("apt29"), "APT29", "ransomware")
TL = {10: "10 s", 60: "1 min", 300: "5 min", 900: "15 min", 3600: "1 h", 21600: "6 h", 86400: "24 h"}


def xt(ax, keys):
    ax.set_xscale("log"); ax.xaxis.set_major_locator(FixedLocator(keys))
    ax.xaxis.set_major_formatter(FixedFormatter([TL[k] for k in keys])); ax.xaxis.set_minor_locator(NullLocator())


fig, axs = plt.subplots(3, 1, figsize=(CW, 7.4))
a = axs[0]
a.fill_between(ph.delta_s, ph.adversarial_phase, ph.best_phase, color="#7B241C", alpha=0.13, lw=0,
               label="last 15 min, phase range")
a.plot(e1.delta_s, e1.agg_esr_median_case, "-o", color="#1B4F72", ms=3, lw=1.4, label="whole intrusion")
for Wm, c, m in ((240, "#7F8C8D", "s"), (60, "#AF601A", "^"), (15, "#7B241C", "D")):
    a.plot(e1.delta_s, e1[f"late{Wm}_esr_mean"], "-", marker=m, color=c, ms=3, lw=1.1, label=f"last {Wm} min")
xt(a, [10, 60, 300, 3600, 21600, 86400]); a.set_ylim(-0.03, 1.05); a.set_ylabel("ESR")
a.set_title("DFIR timelines: late-stage loss is hidden")
a.legend(loc="upper center", bbox_to_anchor=(0.45, -0.17), ncol=2, fontsize=6.5, handlelength=1.5,
         columnspacing=1.0, labelspacing=0.25)
for ax, Wm, title in ((axs[1], 15, "Replay, last 15 min"), (axs[2], 5, "Replay, last 5 min")):
    q = r3[(r3.W_min == Wm) & (r3.delta_s <= 3600)]
    g = q.groupby(["group", "delta_s"])[["esr_mean", "esr_p10"]].mean().reset_index()
    for grp, c, m in (("APT29", "#1B4F72", "o"), ("ransomware", "#7B241C", "s")):
        dd = g[g.group == grp]
        ax.plot(dd.delta_s, dd.esr_mean, "-", marker=m, color=c, ms=3, lw=1.3, label=f"{grp}, mean")
        ax.plot(dd.delta_s, dd.esr_p10, ":", marker=m, mfc="white", color=c, ms=3, lw=1.1, label=f"{grp}, 10th pct")
    rr = q[q.group == "ransomware"].groupby("delta_s").esr_p10.agg(["min", "max"]).reset_index()
    ax.fill_between(rr.delta_s, rr["min"], rr["max"], color="#7B241C", alpha=0.10, lw=0,
                    label="ransomware 10th pct range")
    u = q.groupby("delta_s").uniform_prediction.first().reset_index()
    ax.plot(u.delta_s, u.uniform_prediction, "--", color="#6B6B6B", lw=0.9, label="uniform model")
    xt(ax, [10, 60, 300, 900, 3600]); ax.set_xlim(7, 5000); ax.set_ylim(-0.03, 1.05)
    ax.set_ylabel("ESR$_{AV}$"); ax.set_title(title)
axs[2].set_xlabel("Anchoring interval \u0394")
axs[2].legend(loc="upper center", bbox_to_anchor=(0.45, -0.3), ncol=2, fontsize=6.5, handlelength=1.8,
              columnspacing=1.0, labelspacing=0.25)
for ax, l in zip(axs, "abc"):
    panel_letter(ax, l)
fig.tight_layout(h_pad=0.4); fig.savefig(OUT / "fig3_esr_interval.png"); plt.close(fig)
print("figures written to", OUT)
