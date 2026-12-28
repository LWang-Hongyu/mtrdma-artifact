#!/usr/bin/env bash
set -u
LOCK=/tmp/mtrdma_exp.lock
exec 9>"$LOCK"
flock -x 9

DEV=mlx5_2
VICT=192.168.11.6
S51="ssh -n -o BatchMode=yes -o StrictHostKeyChecking=accept-new rdmauser@192.0.2.11"
OUT=/opt/mtrdma/hpdc_supp_20261223
LOGS="$OUT/w64_logs"
mkdir -p "$LOGS"

gcc -O2 -Wall -o "$OUT/mr_active_w64" "$OUT/mr_active_w64.c" -libverbs || exit 1

CSV="$OUT/eqbytes_w64_n5.csv"
echo "order,rep,arm,port,n_mr,mr_sz,wr_sz,mr_ok,mr_fail,atk_rate_wrs,victim_med_gbps,victim_min_gbps,victim_samples,rc_atk" > "$CSV"

clean_bw() {
  pkill -9 -x ib_write_bw 2>/dev/null || true
  pkill -9 -x mr_active_w64 2>/dev/null || true
  $S51 "pkill -9 -x ib_write_bw 2>/dev/null || true" >/dev/null 2>&1 || true
  sleep 0.5
}

order=0
for rep in 1 2 3 4 5; do
  if [ $((rep % 2)) -eq 1 ]; then arms="1x64KiB_w64B 1024x64B_samebuf"; else arms="1024x64B_samebuf 1x64KiB_w64B"; fi
  for arm in $arms; do
    order=$((order + 1))
    port=$((19200 + order))
    tag="w64_r${rep}_${arm}"
    clean_bw
    $S51 "setsid ib_write_bw -d $DEV -x 3 -R -s 65536 -q 1 -p $port -F --report_gbits >/dev/null 2>&1 & sleep 1; pgrep -c -x ib_write_bw" > "$LOGS/${tag}_srv.log" 2>&1
    sleep 0.8
    ( stdbuf -oL ib_write_bw -d $DEV -x 3 -R -s 65536 -q 1 -p "$port" -D 1 --run_infinitely --report_gbits -F "$VICT" > "$LOGS/${tag}_bw.log" 2>&1 ) &
    vpid=$!
    sleep 2.5

    if [ "$arm" = "1x64KiB_w64B" ]; then n_mr=1; mr_sz=65536; else n_mr=1024; mr_sz=64; fi
    "$OUT/mr_active_w64" "$DEV" "$n_mr" "$mr_sz" 64 8.0 2 > "$LOGS/${tag}_atk.log" 2>&1
    rc_atk=$?
    sleep 0.5
    clean_bw
    wait "$vpid" 2>/dev/null || true

    line=$(grep 'W64_DONE' "$LOGS/${tag}_atk.log" | tail -n 1)
    mr_ok=$(echo "$line" | sed -n 's/.*ok=\([0-9]*\).*/\1/p')
    mr_fail=$(echo "$line" | sed -n 's/.*fail=\([0-9]*\).*/\1/p')
    rate=$(echo "$line" | sed -n 's/.*rate=\([0-9.]*\).*/\1/p')

    stats=$(python3 - "$LOGS/${tag}_bw.log" << 'PY'
import sys, re, statistics
vals = []
for ln in open(sys.argv[1], errors='ignore'):
    if re.match(r'^\s*\d+\s+\d+\s+[0-9.]+\s+[0-9.]+\s+[0-9.]+\s*$', ln):
        vals.append(float(ln.split()[3]))
core = vals[2:-1] if len(vals) > 5 else vals
print(f"{statistics.median(core):.3f},{min(core):.3f},{len(core)}" if core else "NA,NA,0")
PY
)
    echo "$order,$rep,$arm,$port,$n_mr,$mr_sz,64,$mr_ok,$mr_fail,$rate,$stats,$rc_atk" >> "$CSV"
  done
done

echo "=== EQBYTES W64 SUMMARY ==="
cat "$CSV"
echo "STAGE3_W64_DONE"
