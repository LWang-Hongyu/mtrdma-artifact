#!/usr/bin/env bash
# exp57b 20261220 — Path B task B2: barrier-synchronized high-density scaling.
# 64/128/256 tenants x (native, protected) x n=3. All N workers rendezvous on
# a common T0 (driver publishes CLOCK_MONOTONIC ns once all report ready), then
# churn one RC QP each inside [T0, T0+10s]. Aggregates use window successes.
set -u
B=${MTRDMA_ROOT:-/opt/mtrdma}/build
BASE=/opt/mtrdma/unified_repro_20261216
CG=/sys/fs/cgroup/rdma/atc27_split_b
DEV=mlx5_2
DUR=10
REPS=${N:-3}
RUN_ID=${RUN_ID:-exp57b_manual}
OUT=$BASE/$RUN_ID
PW=$(sed -n 's/^PW=//p' /opt/mtrdma/sudo.env | tr -d '"')
mkdir -p "$OUT"

gcc -O2 -o "$OUT/exp57_worker" "$BASE/exp57_worker2.c" -libverbs || exit 70

mono_ns() { python3 -c 'import time; print(time.monotonic_ns())'; }

cleanup() {
  sudo -n -p '' pkill -9 -f "tenant_manager_daemon$" 2>/dev/null || true
  pkill -9 -x exp57_worker 2>/dev/null || true
  sudo -n -p '' bash -c 'rm -f /dev/shm/rdma_intercept_* /dev/shm/mtrdma_*' 2>/dev/null || true
  echo "$DEV hca_handle=max hca_object=max" > "$CG/mrdereg_native_20261209/rdma.max" 2>/dev/null || true
  sleep 1
}

SUM="$OUT/exp57b_summary.csv"
echo "rep,arm,tenants,attempts,success,fail,agg_thr_qps,jain,p50_ms,p99_ms,min_start,max_start,min_end,max_end,overlap_s" > "$SUM"

ARMS=${ARMS:-native protected}
for arm in $ARMS; do
  for T in 64 128 256; do
    for rep in $(seq 1 "$REPS"); do
      cleanup
      tag="${arm}_${T}t_r${rep}"
      for i in $(seq 1 "$T"); do mkdir -p "$CG/exp57t$i"; done
      rm -f "$OUT/ready_$tag.txt" "$OUT/start_$tag.txt"
      touch "$OUT/ready_$tag.txt"

      if [[ "$arm" == "protected" ]]; then
        : > "$OUT/binding_$tag.conf"
        for i in $(seq 1 "$T"); do
          echo "/atc27_split_b/exp57t$i $i" >> "$OUT/binding_$tag.conf"
        done
        sudo -n -b env MTRDMA_BINDING_CONFIG="$OUT/binding_$tag.conf" "$B/tenant_manager_daemon" >"$OUT/${tag}_daemon.log" 2>&1
        sleep 2
        : > "$OUT/${tag}_create.log"
        for i in $(seq 1 "$T"); do
          sudo -n env MTRDMA_BINDING_CONFIG="$OUT/binding_$tag.conf" "$B/tenant_manager" --create "$i" --name "exp57t$i" --quota 10,1000,65536 >>"$OUT/${tag}_create.log" 2>&1 \
            || echo "create $i FAILED" >> "$OUT/${tag}_create.log"
        done
        if grep -q 'create .* FAILED' "$OUT/${tag}_create.log"; then
          echo "FATAL: create failures in $tag" >&2; exit 63
        fi
        # readiness: every tenant must answer --status
        for i in $(seq 1 "$T"); do
          for wi in $(seq 1 30); do
            sudo -n -p '' env MTRDMA_BINDING_CONFIG="$OUT/binding_$tag.conf" "$B/tenant_manager" --status "$i" >/dev/null 2>&1 && break
            sleep 0.5
          done
        done
      fi

      pids=""
      for i in $(seq 1 "$T"); do
        if [[ "$arm" == "protected" ]]; then
          PRE="MTRDMA_BINDING_CONFIG=$OUT/binding_$tag.conf LD_PRELOAD=$B/librdma_intercept.so RDMA_INTERCEPT_ENABLE=1 RDMA_INTERCEPT_ENABLE_QP_CONTROL=1 RDMA_TENANT_ID=$i"
          ( cd "$CG/exp57t$i" && echo "$BASHPID" > cgroup.procs && exec env $PRE "$OUT/exp57_worker" --id="$i" --dur="$DUR" --dev="$DEV" \
              --ready-file="$OUT/ready_$tag.txt" --start-file="$OUT/start_$tag.txt" \
              --out="$OUT/${tag}_t${i}.csv" >"$OUT/${tag}_t${i}.log" 2>&1 ) &
        else
          ( cd "$CG/exp57t$i" && echo "$BASHPID" > cgroup.procs && exec "$OUT/exp57_worker" --id="$i" --dur="$DUR" --dev="$DEV" \
              --ready-file="$OUT/ready_$tag.txt" --start-file="$OUT/start_$tag.txt" \
              --out="$OUT/${tag}_t${i}.csv" >"$OUT/${tag}_t${i}.log" 2>&1 ) &
        fi
        pids="$pids $!"
        sleep 0.05
      done

      # barrier: wait until all T ready (they init + warmup first)
      for wi in $(seq 1 600); do
        n=$(wc -l < "$OUT/ready_$tag.txt")
        [ "$n" -ge "$T" ] && break
        sleep 0.2
      done
      n=$(wc -l < "$OUT/ready_$tag.txt")
      if [ "$n" -lt "$T" ]; then
        echo "FATAL: only $n/$T workers ready for $tag" >&2; exit 64
      fi
      T0=$(mono_ns)
      T0=$((T0 + 1000000000)) # T0 = all_ready + 1.0 s
      echo "$T0" > "$OUT/start_$tag.txt"

      for p in $pids; do wait "$p" 2>/dev/null || true; done

      python3 - "$rep" "$arm" "$T" "$OUT" "$tag" "$DUR" >> "$SUM" << 'PYEOF'
import sys, glob, statistics
rep, arm, T, OUT, tag, DUR = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5], float(sys.argv[6])
files = sorted(glob.glob(f"{OUT}/{tag}_t*.csv"))
att = ok = bad = 0
win = []; starts = []; ends = []; p50s = []; p99s = []
for f in files:
    rows = open(f).read().strip().splitlines()
    if len(rows) < 2: continue
    c = rows[1].split(",")
    att += int(c[1]); ok += int(c[2]); bad += int(c[3])
    win.append(int(c[4])); starts.append(int(c[5])); ends.append(int(c[6]))
    p50s.append(float(c[7])); p99s.append(float(c[8]))
n = len(win)
if n < T:
    print(f"{rep},{arm},{T},{att},{ok},{bad},NA,NA,NA,NA,NA,NA,NA,NA,only_{n}_of_{T}_workers")
elif bad > 0:
    print(f"{rep},{arm},{T},{att},{ok},{bad},NA,NA,NA,NA,NA,NA,NA,NA,{bad}_qp_failures")
else:
    agg = sum(win) / DUR
    tot = float(sum(win))
    jain = (tot * tot) / (n * sum(float(x) * float(x) for x in win)) if tot > 0 else 0.0
    mn_st, mx_st, mn_en, mx_en = min(starts), max(starts), min(ends), max(ends)
    overlap = (mn_en - mx_st) / 1e9
    print(f"{rep},{arm},{T},{att},{ok},{bad},{agg:.1f},{jain:.6f},"
          f"{statistics.median(p50s):.4f},{statistics.median(p99s):.4f},"
          f"{mn_st},{mx_st},{mn_en},{mx_en},{overlap:.3f}")
PYEOF
      echo "DONE $tag"
    done
  done
done

cleanup
echo "DONE_EXP57B"
