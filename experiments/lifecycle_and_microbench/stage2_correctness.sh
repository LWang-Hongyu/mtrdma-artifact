#!/usr/bin/env bash
# stage2_driver.sh — gate regression on SHA256SUMS.final (Fix #1 build).
# 1) hash check  2) p0a t1-t10(+a3mr) n=5  3) validate  4) t9 residue  5) gate32
set -u
B=${MTRDMA_ROOT:-/opt/mtrdma}
BASE=/opt/mtrdma/unified_repro_20261216
PW=$(sed -n 's/^PW=//p' /opt/mtrdma/sudo.env | tr -d '"')
TS=fix1_$(date +%Y%m%d_%H%M%S)
OUT=$BASE/stage2_$TS

sudo -n -p '' pkill -9 -f "tenant_manager_daemon$" 2>/dev/null || true
sudo -n -p '' bash -c 'rm -f /dev/shm/rdma_intercept_* /dev/shm/mtrdma_*' 2>/dev/null || true
sleep 1
flock -n /tmp/mtrdma_exp.lock echo LOCK_ACQUIRED || { echo LOCK_STILL_BUSY; exit 73; }

echo "== hash gate =="
cd "$B/build" && sha256sum -c "$BASE/SHA256SUMS.final" || exit 74

echo "== p0a n=5 (5 reps) =="
mkdir -p "$OUT"
cd "$B/build" && sha256sum -c "$BASE/SHA256SUMS.final" > "$OUT/preflight_sha256.txt" 2>&1
cat "$OUT/preflight_sha256.txt"
export SUITE_LOCK=1
for i in 1 2 3 4 5; do
  flock --close -w 60 /tmp/mtrdma_exp.lock bash "$BASE/p0a.sh" "$OUT/p0a_$i" > "$OUT/p0a_${i}.log" 2>&1
  echo "P0A_REP${i}_RC=$?"
  tail -n 3 "$OUT/p0a_${i}.log"
done

echo "== validate =="
python3 "$BASE/validate.py" "$OUT" p0a 5; echo "VALIDATE_RC=$?"

echo "== t9 residue extraction =="
grep -h 't9' "$OUT"/p0a_*/p0a_summary.csv 2>/dev/null | head -n 6
for i in 1 2 3 4 5; do
  grep -hE 'residue|drained|ledger' "$OUT/p0a_${i}"/t9*.log 2>/dev/null | tail -n 3
done
echo "== daemon SIGABRT check across reps =="
grep -lc 'SIGABRT\|Aborted' "$OUT"/p0a_*/daemon.log 2>/dev/null | wc -l

echo "== gate32 =="
flock --close -w 60 /tmp/mtrdma_exp.lock bash "$BASE/gate32.sh" "$OUT/gate32" > "$OUT/gate32.log" 2>&1
echo "GATE32_RC=$?"
tail -n 6 "$OUT/gate32.log"

echo "STAGE2_DONE $TS"
