"""Revision analyses for the SINERGI manuscript (major revision, Dec 2026).

Usage:
    python revision_analyses.py <labels_dir> <out_dir>

<labels_dir> holds Hayabusa v4.5.2 label files:
    hb_apt29_day1_labels.csv.gz, hb_apt29_day2_labels.csv.gz   (OTRF APT29 evaluation)
    hb_splunk_<dataset>_labels.csv.gz                          (Splunk attack_data ransomware executions)
and dfir_ransomware_cases.csv (45 coded DFIR Report intrusions).

Model (host-side anchoring agent, remote forwarder):
    batch boundaries b_k = phi + k*Delta; the root of the batch closed at b_k is committed at b_k + L.
    An event at t_e is VERIFIABLE if its batch was committed before the agent stopped (t_c or an earlier kill),
    i.e. t_e <= b*, b* = phi + floor((t_cut - L - phi)/Delta)*Delta.
    It is AVAILABLE if a copy reached the remote collector: t_e + F <= min(t_c, t_kill, t_outage).
    ESR_AV (main metric) counts events that are both available and verifiable.
"""
import sys, time, hashlib
from pathlib import Path
import numpy as np
import pandas as pd

LAB = Path(sys.argv[1]); OUT = Path(sys.argv[2]); OUT.mkdir(parents=True, exist_ok=True)
RNG = np.random.default_rng(20261217)
F_DEF = 1.0                      # forwarding latency (s)
STEP = 15.0                      # spacing of injected clearing times (s)
NPH = 64                         # evenly spaced anchoring phases
DELTAS = {"10 s": 10, "1 min": 60, "5 min": 300, "15 min": 900, "1 h": 3600}
LEVEL_W = {"low": 1, "med": 2, "high": 3, "crit": 4}

FAMILY = {
    "apt29_day1": ("APT29 day 1 (espionage emulation)", "OTRF"),
    "apt29_day2": ("APT29 day 2 (espionage emulation)", "OTRF"),
    "chaos_ransomware__sysmon": ("Chaos", "Splunk"),
    "chaos_ransomware__spread_in_root_drives__sysmon": ("Chaos (drive spreading)", "Splunk"),
    "clop__clop_a__windows-sysmon": ("Clop", "Splunk"),
    "conti__conti_leak__windows-sysmon": ("Conti (leaked builder)", "Splunk"),
    "conti__inf1__windows-sysmon": ("Conti", "Splunk"),
    "lockbit_ransomware__sysmon": ("LockBit", "Splunk"),
    "prestige_ransomware__sysmon": ("Prestige", "Splunk"),
    "ransomware_ttp__data1__windows-sysmon": ("Ransomware TTP set 1", "Splunk"),
    "ransomware_ttp__data2__windows-sysmon": ("Ransomware TTP set 2", "Splunk"),
    "revil__inf1__windows-sysmon": ("REvil", "Splunk"),
}


def load(name):
    f = LAB / (f"hb_{name}_labels.csv.gz" if name.startswith("apt29") else f"hb_splunk_{name}_labels.csv.gz")
    d = pd.read_csv(f, usecols=["ts", "Level", "MitreTactics", "MitreTags", "Computer", "high_value"], low_memory=False)
    d["ts"] = pd.to_datetime(d.ts, utc=True, format="ISO8601")
    t0 = d.ts.min()
    d["t"] = (d.ts - t0).dt.total_seconds()
    return d.sort_values("t").reset_index(drop=True)


DATA = {n: load(n) for n in FAMILY}


def hv_times(d, mode="default"):
    tagged = d.MitreTactics.notna()
    if mode == "default":
        m = tagged & d.Level.isin(["low", "med", "high", "crit"])
    elif mode == "med+":
        m = tagged & d.Level.isin(["med", "high", "crit"])
    elif mode == "high+":
        m = tagged & d.Level.isin(["high", "crit"])
    else:
        raise ValueError(mode)
    sub = d[m]
    return sub.t.values, sub.Level.map(LEVEL_W).fillna(1).values


def esr_grid(t, w, end, Ws, d, L, F=F_DEF, phases=None, kill_before=0.0, outage_before=None, tclear=None):
    """Return (tclear, esr_av[n_clear, n_phase], esr_v[...]) for weighted events t (sorted) with weights w."""
    if tclear is None:
        tclear = np.arange(min(Ws, np.floor(end)), end + STEP, STEP)
    cw = np.concatenate([[0.0], np.cumsum(w)])
    tot = lambda x: cw[np.searchsorted(t, x, "right")]
    win_lo = tot(tclear - Ws - 1e-9)
    n_win = tot(tclear) - win_lo
    ok = n_win > 0
    tclear, n_win, win_lo = tclear[ok], n_win[ok], win_lo[ok]
    if phases is None:
        phases = (np.arange(NPH) + 0.5) / NPH * d
    tkill = tclear - kill_before
    bstar = phases[None, :] + np.floor((tkill[:, None] - L - phases[None, :]) / d) * d
    avail_cut = tkill - F
    if outage_before is not None:
        avail_cut = np.minimum(avail_cut, tclear - outage_before - F)
    v = np.clip(tot(np.minimum(bstar, tclear[:, None])) - win_lo[:, None], 0, None) / n_win[:, None]
    av = np.clip(tot(np.minimum(bstar, avail_cut[:, None])) - win_lo[:, None], 0, None) / n_win[:, None]
    return tclear, av, v


def summarise(av):
    per_clear = av.mean(1)
    return dict(esr_mean=av.mean(), esr_p10=np.quantile(per_clear, 0.10), esr_worst=av.min())


# ---------------- R1: dataset summary ----------------
r1 = []
for n, (fam, src) in FAMILY.items():
    d = DATA[n]; t, _ = hv_times(d)
    r1.append(dict(dataset=n, family=fam, source=src, detections=len(d), high_value=len(t),
                   span_min=round(d.t.max() / 60, 1), hosts=d.Computer.nunique()))
R1 = pd.DataFrame(r1); R1.to_csv(OUT / "r1_datasets.csv", index=False)

# ---------------- R2: burstiness ----------------
r2 = []
for n in FAMILY:
    t, _ = hv_times(DATA[n])
    if len(t) < 10:
        continue
    span = max(t.max(), 60.0)
    c60 = np.bincount((t // 60).astype(int), minlength=int(span // 60) + 1)
    fano = c60.var() / c60.mean() if c60.mean() > 0 else np.nan
    starts = np.arange(0, max(span - 300, 0) + 1, 5.0)
    mx5 = max(np.searchsorted(t, s + 300, "left") - np.searchsorted(t, s, "left") for s in starts) if len(starts) else len(t)
    iet = np.diff(t); iet = iet[iet >= 0]
    B = (iet.std() - iet.mean()) / (iet.std() + iet.mean()) if len(iet) > 1 else np.nan
    r2.append(dict(dataset=n, family=FAMILY[n][0], hv=len(t), hv_per_min=len(t) / (span / 60), fano_60s=fano,
                   max_share_5min=mx5 / len(t), burstiness_B=B))
R2 = pd.DataFrame(r2); R2.to_csv(OUT / "r2_burstiness.csv", index=False)

# ---------------- R3: replay ESR (ESR_AV, ESR_V) ----------------
r3 = []
for n in FAMILY:
    d = DATA[n]; t, _ = hv_times(d); w = np.ones_like(t); end = d.t.max()
    for Wm in (5, 15):
        if (Wm == 15 and end < 1200) or end + 30 < Wm * 60 or len(t) < 10:
            continue
        for dl, dd in DELTAS.items():
            for L in (2.0, 15.0, 768.0):
                tc, av, v = esr_grid(t, w, end, Wm * 60.0, dd, L)
                if len(tc) == 0:
                    continue
                s = summarise(av)
                r3.append(dict(dataset=n, family=FAMILY[n][0], W_min=Wm, delta=dl, delta_s=dd, L_s=L,
                               n_clear=len(tc), esr_v_mean=v.mean(), **s,
                               uniform_prediction=max(0.0, 1 - (L + dd / 2) / (Wm * 60))))
R3 = pd.DataFrame(r3); R3.to_csv(OUT / "r3_replay_esr.csv", index=False)

# ---------------- R4: label robustness (W=15 or 5, L=15) ----------------
r4 = []
for n in FAMILY:
    d = DATA[n]; end = d.t.max(); Wm = 15 if end >= 1200 else 5
    base_t, base_w = hv_times(d)
    if len(base_t) < 10:
        continue
    variants = {"low+ (default)": (base_t, np.ones_like(base_t)), "level-weighted": (base_t, base_w)}
    for mode in ("med+", "high+"):
        tt, _ = hv_times(d, mode)
        if len(tt) >= 10:
            variants[mode] = (tt, np.ones_like(tt))
    tagged_low = d.MitreTactics.notna() & d.Level.isin(["low", "med", "high", "crit"])
    hv_idx = np.where(tagged_low)[0]; non_idx = np.where(~tagged_low)[0]
    for frac in (0.1, 0.2):
        for rep in range(20):
            k = int(frac * len(hv_idx))
            keep = RNG.choice(hv_idx, len(hv_idx) - k, replace=False)
            add = RNG.choice(non_idx, min(k, len(non_idx)), replace=False)
            tt = np.sort(d.t.values[np.concatenate([keep, add])])
            variants[f"relabel {int(frac*100)}% #{rep}"] = (tt, np.ones_like(tt))
    for vn, (tt, ww) in variants.items():
        for dl in ("1 min", "5 min"):
            tc, av, _ = esr_grid(tt, ww, end, Wm * 60.0, DELTAS[dl], 15.0)
            if len(tc):
                r4.append(dict(dataset=n, W_min=Wm, variant=vn.split(" #")[0], rep=vn, delta=dl, **summarise(av)))
R4 = pd.DataFrame(r4)
R4s = R4.groupby(["dataset", "W_min", "variant", "delta"])[["esr_mean", "esr_p10", "esr_worst"]].mean().reset_index()
R4s.to_csv(OUT / "r4_label_robustness.csv", index=False)

# ---------------- R5: Monte Carlo convergence, bootstrap CI, event shape ----------------
cases = pd.read_csv(LAB / "dfir_ransomware_cases.csv")
T = cases.loc[cases.ransomware_deployed & cases.ttr_h.notna(), "ttr_h"].values * 3600.0


def e1_late(T, d, L, N, rng, W=900.0, shape=None):
    phase = rng.uniform(0, d, size=(len(T), N))
    lost = np.minimum(L + np.mod(T[:, None] - L - phase, d), np.minimum(W, T)[:, None])
    Wc = np.minimum(W, T)[:, None]
    if shape is None:
        return np.clip(1 - lost / Wc, 0, 1)
    a, b = shape  # Beta density of event position u in [0,1] across the window (1 = clearing time)
    from scipy.stats import beta as B
    return B.cdf(np.clip(1 - lost / Wc, 0, 1), a, b)


r5 = []
for dl in ("1 min", "5 min", "1 h"):
    for N in (100, 250, 500, 1000, 2000, 5000, 10000):
        est = [e1_late(T, DELTAS[dl], 15.0, N, np.random.default_rng(s)).mean() for s in range(30)]
        r5.append(dict(delta=dl, N=N, late15_mean=np.mean(est), late15_sd_across_runs=np.std(est, ddof=1)))
R5 = pd.DataFrame(r5); R5.to_csv(OUT / "r5_mc_convergence.csv", index=False)

r5b = []
for dl, dd in DELTAS.items():
    per_case = e1_late(T, dd, 15.0, 2000, np.random.default_rng(1)).mean(1)
    boots = [per_case[RNG.integers(0, len(T), len(T))].mean() for _ in range(2000)]
    adv = np.clip(1 - np.minimum(15.0 + dd, np.minimum(900.0, T)) / np.minimum(900.0, T), 0, 1).mean()
    best = np.clip(1 - np.minimum(15.0, np.minimum(900.0, T)) / np.minimum(900.0, T), 0, 1).mean()
    r5b.append(dict(delta=dl, late15_mean=per_case.mean(), ci95_lo=np.quantile(boots, 0.025),
                    ci95_hi=np.quantile(boots, 0.975), adversarial_phase=adv, best_phase=best))
pd.DataFrame(r5b).to_csv(OUT / "r5_mc_bootstrap_phase.csv", index=False)

r5c = []
for sname, shape in (("uniform", None), ("front-loaded Beta(1,2)", (1, 2)), ("back-loaded Beta(2,1)", (2, 1)),
                     ("strongly back-loaded Beta(4,1)", (4, 1))):
    for dl, dd in DELTAS.items():
        r5c.append(dict(event_shape=sname, delta=dl,
                        late15_mean=e1_late(T, dd, 15.0, 2000, np.random.default_rng(2), shape=shape).mean()))
pd.DataFrame(r5c).to_csv(OUT / "r5_event_shape.csv", index=False)

# ---------------- R6: clearing time relative to deployment ----------------
# Window of interest: last 15 min before deployment t_d; clearing at t_d - s.
r6 = []
for s_min in (0, 5, 15, 30, 60):
    s = s_min * 60.0
    for dl in ("1 min", "5 min", "15 min"):
        dd = DELTAS[dl]
        # uniform-event model (E1 timelines)
        ph = RNG.uniform(0, dd, size=20000)
        tau = 15.0 + np.mod(-15.0 - ph, dd)            # unprovable tail ending at clearing
        lo, hi = max(0.0, 900.0 - s - tau.mean()), 900.0 - s
        surv_alive = 1 - np.clip(np.minimum(tau, np.maximum(900.0 - s, 0)), 0, None) / 900.0
        surv_killed = np.clip(900.0 - s - tau, 0, None) / 900.0
        r6.append(dict(model="uniform events", dataset="E1 (38 DFIR timelines)", clear_before_deploy_min=s_min, delta=dl,
                       esr_agent_survives=surv_alive.mean(), esr_agent_killed=surv_killed.mean()))
        # replay datasets
        for n in FAMILY:
            d = DATA[n]; t, _ = hv_times(d); end = d.t.max()
            if end < 900 + s or len(t) < 10:
                continue
            td = np.arange(900.0 + s, end + STEP, STEP)
            tc = td - s
            cw = np.concatenate([[0.0], np.cumsum(np.ones_like(t))]); tot = lambda x: cw[np.searchsorted(t, x, "right")]
            lo_ = tot(td - 900.0 - 1e-9); nwin = tot(td) - lo_; ok = nwin > 0
            td, tc, lo_, nwin = td[ok], tc[ok], lo_[ok], nwin[ok]
            phs = (np.arange(NPH) + 0.5) / NPH * dd
            bstar = phs[None, :] + np.floor((tc[:, None] - 15.0 - phs[None, :]) / dd) * dd
            cut = np.minimum(bstar, (tc - F_DEF)[:, None])
            lost_tail = np.clip(tot(tc)[:, None] - np.maximum(tot(cut), lo_[:, None]), 0, None)
            lost_tail = np.where(tc[:, None] > td[:, None] - 900.0, lost_tail, 0)
            alive = 1 - lost_tail / nwin[:, None]
            killed = np.clip(tot(cut) - lo_[:, None], 0, None) / nwin[:, None]
            r6.append(dict(model="replay", dataset=n, clear_before_deploy_min=s_min, delta=dl,
                           esr_agent_survives=alive.mean(), esr_agent_killed=killed.mean()))
R6 = pd.DataFrame(r6); R6.to_csv(OUT / "r6_clearing_shift.csv", index=False)

# ---------------- R7: adversarial scenarios (W=15 if possible, L=15, Delta=1 min / 5 min) ----------------
r7 = []
for n in FAMILY:
    d = DATA[n]; t, _ = hv_times(d); end = d.t.max(); w = np.ones_like(t)
    Wm = 15 if end >= 1200 else 5; Ws = Wm * 60.0
    if len(t) < 10 or end + 30 < Ws:
        continue
    # time right after the densest 60-s burst (adaptive clearing)
    starts = np.arange(min(Ws, np.floor(end)) - 60, end - 59, 1.0)
    if len(starts) == 0:
        continue
    counts = np.searchsorted(t, starts + 60, "left") - np.searchsorted(t, starts, "left")
    t_burst = np.array([starts[np.argmax(counts)] + 61.0])
    for dl in ("1 min", "5 min"):
        dd = DELTAS[dl]
        base = esr_grid(t, w, end, Ws, dd, 15.0)
        r7.append(dict(dataset=n, W_min=Wm, delta=dl, scenario="clearing at injected times (baseline)", **summarise(base[1])))
        tc, av, _ = esr_grid(t, w, end, Ws, dd, 15.0, tclear=t_burst)
        if len(tc):
            r7.append(dict(dataset=n, W_min=Wm, delta=dl, scenario="clearing right after densest 60-s burst", **summarise(av)))
        # phase-locked: clearing just before the next commit -> tail = Delta + L
        tc_all = np.arange(min(Ws, np.floor(end)), end + STEP, STEP)
        ph_adv = np.mod(tc_all - 15.0 - dd + 1e-3, dd)
        tcs, avs = [], []
        for tci, phi in zip(tc_all, ph_adv):
            r = esr_grid(t, w, end, Ws, dd, 15.0, phases=np.array([phi]), tclear=np.array([tci]))
            if len(r[0]):
                avs.append(r[1][0, 0])
        r7.append(dict(dataset=n, W_min=Wm, delta=dl, scenario="clearing just before the next commit",
                       esr_mean=np.mean(avs), esr_p10=np.quantile(avs, 0.1), esr_worst=np.min(avs)))
        for kb in (1, 5):
            r = esr_grid(t, w, end, Ws, dd, 15.0, kill_before=kb * 60.0)
            r7.append(dict(dataset=n, W_min=Wm, delta=dl, scenario=f"agent stopped {kb} min before clearing", **summarise(r[1])))
        for ob in (1, 5):
            r = esr_grid(t, w, end, Ws, dd, 15.0, outage_before=ob * 60.0)
            s = summarise(r[1])
            r7.append(dict(dataset=n, W_min=Wm, delta=dl, scenario=f"collector down {ob} min before clearing",
                           esr_v_mean=r[2].mean(), **s))
R7 = pd.DataFrame(r7); R7.to_csv(OUT / "r7_adversarial.csv", index=False)

# ---------------- R8: multi-host aggregation (measured) ----------------
def leaf(x): return hashlib.sha256(b"\x00" + x).digest()
def node(a, b): return hashlib.sha256(b"\x01" + a + b).digest()
def root(leaves):
    lv = leaves
    while len(lv) > 1:
        nxt = [node(lv[i], lv[i + 1]) for i in range(0, len(lv) - 1, 2)]
        if len(lv) % 2: nxt.append(lv[-1])
        lv = nxt
    return lv[0]

apt = pd.concat([DATA["apt29_day1"], DATA["apt29_day2"]])
rate_host = len(apt) / ((DATA["apt29_day1"].t.max() + DATA["apt29_day2"].t.max()) * 4)  # detections/s/host
raw_rate_host = (196081 + 587286) / ((DATA["apt29_day1"].t.max() + DATA["apt29_day2"].t.max()) * 4)
r8 = []
payload = b"x" * 32
for dl, dd in (("10 s", 10), ("1 min", 60)):
    per_host = max(1, int(round(raw_rate_host * dd)))
    for N in (1, 10, 100, 1000):
        if N * per_host > 4_000_000:
            continue
        t0 = time.perf_counter()
        host_roots = [root([leaf(payload + i.to_bytes(4, "big") + h.to_bytes(4, "big")) for i in range(per_host)])
                      for h in range(N)]
        t1 = time.perf_counter()
        g = root(host_roots)
        t2 = time.perf_counter()
        depth = int(np.ceil(np.log2(per_host))) + int(np.ceil(np.log2(N))) if N > 1 else int(np.ceil(np.log2(per_host)))
        r8.append(dict(delta=dl, hosts=N, events_per_host_per_batch=per_host, total_leaves=N * per_host,
                       host_trees_s=t1 - t0, global_root_s=t2 - t1, build_s=t2 - t0, proof_bytes=32 * depth,
                       anchors_per_day=86400 // dd, anchors_per_host_per_day=(86400 // dd) / N))
R8 = pd.DataFrame(r8); R8.to_csv(OUT / "r8_multihost.csv", index=False)
print("raw events/s/host (APT29):", round(raw_rate_host, 1))
print("done")
