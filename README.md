# Anchoring Interval and Evidence Survival of Blockchain-Anchored Logs under Ransomware

Code, data and results for the paper by A. I. Fajri, M. I. Irawan and F. Mahananto
(Institut Teknologi Sepuluh Nopember), submitted to *SINERGI*.

Ransomware operators often clear Windows event logs shortly before encryption. The paper asks how
often log batches must be anchored to a ledger so that the evidence of the final minutes of an
intrusion stays verifiable. It defines a late-stage evidence survival rate, ESR_AV, which counts
an event only if a copy reached a remote collector **and** a committed Merkle root covers it.

This repository regenerates every number, table and figure in the paper from the labelled data.

## Quick start

```bash
python3 -m pip install -r requirements.txt
bash reproduce.sh            # writes out/, then compares out/results with results/
```

The run takes about 15 seconds on a two-core machine. The last line should read
`RESULT: all reproduced`. Wall-clock timing columns (Merkle build times in `r8_multihost.csv`)
depend on the machine and are reported but not compared.

## Contents

| Path | What it is |
|---|---|
| `data/dfir_ransomware_cases.csv` | D1: 45 ransomware intrusions coded from The DFIR Report (2020–2026) |
| `data/labels/hb_apt29_day{1,2}_labels.csv.gz` | D2: Hayabusa 4.5.2 labels of the OTRF APT29 evaluation dataset |
| `data/labels/hb_splunk_*_labels.csv.gz` | D3: Hayabusa 4.5.2 labels of ten Splunk Attack Data ransomware executions |
| `scripts/esr_e1_e2.py` | E1 Monte Carlo over the DFIR timelines; first APT29 replay |
| `scripts/e3_substrate_synthesis.py` | First substrate synthesis and daily fee scenarios |
| `scripts/revision_analyses.py` | R1–R8: datasets, burstiness, ESR_AV replays, label robustness, Monte Carlo convergence and bootstrap, clearing time, adaptive attackers, multi-host aggregation |
| `scripts/substrate_late_stage.py` | Late-stage ESR_AV per substrate (Table 8) and the Table 5 summary |
| `scripts/make_figures.py` | Figures 1–3 |
| `scripts/compare_results.py` | Compares a fresh run with `results/` |
| `scripts/convert_splunk_to_hayabusa_json.py` | Converts Splunk XmlWinEventLog files to flat JSON for Hayabusa |
| `scripts/e3_local_substrates.py` | Local measurements (Merkle batching, hash chain, TCP forwarding, RFC 3161, EVM gas); needs the raw APT29 JSON, OpenSSL 3 and py-evm, and is not part of `reproduce.sh` |
| `results/` | Every result CSV used in the paper |
| `figures/` | Figures 1–3 as published |

Each label file has one row per Hayabusa detection. `high_value` is true when the detection carries a
MITRE ATT&CK tactic and a level of low or above.

## Paper tables and figures

| Paper | Source |
|---|---|
| Table 3 | `data/dfir_ransomware_cases.csv` |
| Table 4 | `results/r1_datasets.csv`, `results/r2_burstiness.csv` |
| Table 5 | `results/e1_esr_by_interval.csv`, `results/r5_mc_bootstrap_phase.csv`, `results/r3_summary_L15.csv` |
| Table 6 | `results/r7_adversarial.csv` |
| Table 8 | `results/r9_substrates_summary.csv`, `results/e3_cost_scenarios.csv`, `results/e3_substrate_metrics.csv` |
| Figure 2 | `data/dfir_ransomware_cases.csv` |
| Figure 3 | `results/e1_esr_by_interval.csv`, `results/r5_mc_bootstrap_phase.csv`, `results/r3_replay_esr.csv` |
| Sensitivity (text) | `results/r4_label_robustness.csv`, `results/r5_mc_convergence.csv`, `results/r5_event_shape.csv`, `results/r6_clearing_shift.csv`, `results/r8_multihost.csv` |

## Parameters

| Parameter | Value |
|---|---|
| Random seeds | 20261213 (E1), 20261217 (revision analyses); repetitions use seeds 0–29 |
| Phases per case (E1) | 2,000 random (convergence checked for 100–10,000) |
| Phases per clearing time (replays) | 64, evenly spaced |
| Clearing injection step | 15 s |
| Forwarding latency F | 1 s |
| Commit latency L | 2, 15 (default), 60 and 768 s |
| Evidence windows W | 15 min (traces of at least 20 min) and 5 min |
| Bootstrap | 2,000 resamples of the 38 cases with a stated time to ransomware |
| Relabelling | 10% and 20%, 20 repetitions |

## Rebuilding the labels from the raw logs

The labels in `data/labels/` are the output of this step; it is only needed to check them.

1. Download the raw logs:
   - APT29: <https://github.com/OTRF/Security-Datasets> (`datasets/compound/apt29/day1`, `day2`).
   - Ransomware: <https://github.com/splunk/attack_data>, under `datasets/malware/`: `chaos_ransomware/`,
     `clop/clop_a/`, `conti/conti_leak/`, `conti/inf1/`, `lockbit_ransomware/`, `prestige_ransomware/`,
     `ransomware_ttp/data1/`, `ransomware_ttp/data2/` and `revil/inf1/`.
2. Convert the Splunk files with `scripts/convert_splunk_to_hayabusa_json.py` (flat JSON with an `@timestamp` field).
3. Run Hayabusa 4.5.2: `hayabusa dfir-timeline -J -w -q -C -U -p verbose -f <file> -o <out.csv>`.

## Sources and licences of the data

- The DFIR Report: case reports at <https://thedfirreport.com/category/ransomware/>. Only the coded
  fields (dates, durations, reported actions) are included here.
- OTRF Security-Datasets (APT29 evaluation) and Splunk Attack Data are redistributed by their owners
  under their own licences; this repository holds only the derived detection labels.
- Hayabusa by Yamato Security: <https://github.com/Yamato-Security/hayabusa>.

The code in this repository is released under the MIT License (see `LICENSE`).

## Citation

If you use this code or data, please cite the paper (see `CITATION.cff`).
