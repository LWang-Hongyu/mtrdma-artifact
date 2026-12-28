#!/usr/bin/env bash
set -u
LOCK=/tmp/mtrdma_exp.lock
exec 9>"$LOCK"
flock -x 9

DEV=mlx5_2
VICT=192.168.11.6
S51="ssh -n -o BatchMode=yes -o StrictHostKeyChecking=accept-new rdmauser@192.0.2.11"
OUT=/opt/mtrdma/hpdc_supp_20261223
LOGS="$OUT/eqbytes_logs"
mkdir -p "$LOGS"

gcc -O2 -Wall -o "$OUT/mr_active_eq" "$OUT/mr_active_eq.c" -libverbs || exit 1

CSV="$OUT/eqbytes_n5.csv"
echo "order,rep,arm,port,n_mr,mr_bytes,mode,mr_ok,mr_fail,atk_rate_wrs,victim_med_gbps,victim_min_gbps,victim_samples,rc_atk" > "$CSV"

clean_bw() {
  pkill -9 -x ib_write_bw 2>/dev/null || true
  pkill -9 -x mr_active_eq 2>/dev/null || true
  $S51 "pkill -9 -x ib_write_bw 2>/dev/null || true" >/dev/null 2>&1 || true
  sleep 0.5
}

python3 - << 'PY' > "$OUT/eqbytes_plan.txt"
import random
arms = ["solo", "1x64B", "1x64KiB", "1024x64B_samebuf", "1024x64B_sep"]
rng = random.Random(20261223)
idx = 0
for rep in range(1, 6):
    a = arms[:]
    rng.shuffle(a)
    for arm in a:
        idx += 1
        print(f"{idx} {rep} {arm} {19100 + idx}")
PY

while read -r order rep arm port; do
  tag="eq_r${rep}_${arm}"
  clean_bw
  $S51 "setsid ib_write_bw -d $DEV -x 3 -R -s 65536 -q 1 -p $port -F --report_gbits >/dev/null 2>&1 & sleep 1; pgrep -c -x ib_write_bw" > "$LOGS/${tag}_srv.log" 2>&1
  sleep 0.8
  ( stdbuf -oL ib_write_bw -d $DEV -x 3 -R -s 65536 -q 1 -p "$port" -D 1 --run_infinitely --report_gbits -F "$VICT" > "$LOGS/${tag}_bw.log" 2>&1 ) &
  vpid=$!
  sleep 2.5

  mr_ok=0; mr_fail=0; rate=0; rc_atk=0; n_mr=0; sz=0; mode=0
  case "$arm" in
    solo)             n_mr=0; sz=0; mode=0 ;;
    1x64B)            n_mr=1; sz=64; mode=0 ;;
    1x64KiB)          n_mr=1; sz=65536; mode=0 ;;
    1024x64B_samebuf) n_mr=1024; sz=64; mode=2 ;;
    1024x64B_sep)     n_mr=1024; sz=64; mode=0 ;;
  esac

  t_start=$(date +%s.%N)
  if [ "$arm" = "solo" ]; then
    sleep 8
  else
    "$OUT/mr_active_eq" "$DEV" "$n_mr" "$sz" 8.0 "$mode" > "$LOGS/${tag}_atk.log" 2>&1
    rc_atk=$?
    sleep 0.5
  fi
  clean_bw
  wait "$vpid" 2>/dev/null || true

  if [ "$arm" != "solo" ]; then
    line=$(grep 'G1_DONE' "$LOGS/${tag}_atk.log" | tail -n 1)
    if [ -n "$line" ]; then
      mr_ok=$(echo "$line" | sed -n 's/.*ok=\([0-9]*\).*/\1/p')
      mr_fail=$(echo "$line" | sed -n 's/.*fail=\([0-9]*\).*/\1/p')
      rate=$(echo "$line" | sed -n 's/.*rate=\([0-9.]*\).*/\1/p')
    fi
  fi

  stats=$(python3 - "$LOGS/${tag}_bw.log" << 'PY'
import sys, re, statistics
vals = []
for ln in open(sys.argv[1], errors='ignore'):
    if re.match(r'^\s*\d+\s+\d+\s+[0-9.]+\s+[0-9.]+\s+[0-9.]+\s*$', ln):
        parts = ln.split()
        vals.append(float(parts[3]))
# Drop first 2 warmup samples and last 1 partial sample
core = vals[2:-1] if len(vals) > 5 else vals
if core:
    print(f"{statistics.median(core):.3f},{min(core):.3f},{len(core)}")
else:
    print("NA,NA,0")
PY
)
  echo "$order,$rep,$arm,$port,$n_mr,$sz,$mode,$mr_ok,$mr_fail,$rate,$stats,$rc_atk" >> "$CSV"
done < "$OUT/eqbytes_plan.txt"

echo "=== EQBYTES SUMMARY ==="
cat "$CSV"
echo "STAGE2_EQBYTES_DONE"
