#!/usr/bin/env bash
# Full engagement in one command: test -> evidence -> fix -> retest -> evidence -> report.
# Everything runs on 127.0.0.1 against the lab in ./momo-lab.
set -euo pipefail
cd "$(dirname "$0")"

TESTER="${TESTER:-Azu Nartey}"
ENGAGEMENT="SikaPay Lab: gray-box API penetration test"
PORT="${LAB_PORT:-5055}"
BASE="http://127.0.0.1:${PORT}"

run_phase () {   # $1 = lab mode, $2 = run folder, $3 = label
  local mode="$1" dir="runs/$2" label="$3"
  rm -rf "$dir"; mkdir -p "$dir"
  LAB_MODE="$mode" LAB_PORT="$PORT" python3 momo-lab/app.py >"$dir/lab-stdout.log" 2>"$dir/sms.log" &
  local pid=$!
  trap "kill $pid 2>/dev/null || true" EXIT
  for _ in $(seq 1 50); do curl -sf "$BASE/api/v1/health" >/dev/null && break; sleep 0.2; done
  echo "== $label (lab mode: $mode)"
  python3 pentest/run_assessment.py --base "$BASE" --sms-log "$dir/sms.log" --out "$dir/evidence" --label "$label"
  kill "$pid"; wait "$pid" 2>/dev/null || true; trap - EXIT
  python3 evidence-kit/evidence_kit.py pack --run "$dir" --catalog pentest/findings_catalog.json \
      --engagement "$ENGAGEMENT" --tester "$TESTER"
  python3 evidence-kit/evidence_kit.py verify --run "$dir"
  rm -f "$dir/sms.log" "$dir/lab-stdout.log"   # lab OTP log is not evidence
}

run_phase vulnerable initial "Initial test"
run_phase fixed      retest  "Retest after fixes"
python3 report/build_report.py --initial runs/initial --retest runs/retest --tester "$TESTER" --out report
echo "Report: report/SikaPay-Lab-Pentest-Report.pdf"
