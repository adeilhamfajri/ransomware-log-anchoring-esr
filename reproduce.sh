#!/usr/bin/env bash
# Regenerate every result CSV and figure from the labelled data, then compare with results/.
# Usage: bash reproduce.sh [output_folder]   (default: out)
set -euo pipefail
cd "$(dirname "$0")"
PY=${PYTHON:-python3}
OUT=${1:-out}
rm -rf "$OUT"; mkdir -p "$OUT/labels" "$OUT/e1" "$OUT/results"

# revision_analyses.py expects the DFIR cases next to the label files
cp data/labels/*.csv.gz data/dfir_ransomware_cases.csv "$OUT/labels/"

# E1/E2 and the first substrate synthesis write next to the script, so run copies in OUT/e1
cp scripts/esr_e1_e2.py scripts/e3_substrate_synthesis.py data/dfir_ransomware_cases.csv "$OUT/e1/"
echo "[1/5] E1 Monte Carlo and APT29 replay";      "$PY" "$OUT/e1/esr_e1_e2.py" "$OUT/labels"
echo "[2/5] substrate synthesis and fee scenarios"; "$PY" "$OUT/e1/e3_substrate_synthesis.py" "$OUT/labels"
cp "$OUT"/e1/*.csv "$OUT/results/"; rm -f "$OUT/results/dfir_ransomware_cases.csv"
echo "[3/5] revision analyses R1-R8";               "$PY" scripts/revision_analyses.py "$OUT/labels" "$OUT/results"
echo "[4/5] substrates (Table 8) and Table 5";      "$PY" scripts/substrate_late_stage.py "$OUT/labels" "$OUT/results"
echo "[5/5] figures";                               "$PY" scripts/make_figures.py "$OUT/results" data/dfir_ransomware_cases.csv "$OUT/figures"
echo; echo "Comparison with the published results:"
"$PY" scripts/compare_results.py results "$OUT/results"
