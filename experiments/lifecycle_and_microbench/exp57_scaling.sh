#!/usr/bin/env bash
# exp57.sh 20261219: paper section 5.7 High-Density Tenant Scalability.
# Per-tenant QP quota 10; tenant counts 64 100 128 192 256; each tenant
# process churns create/destroy of one RC QP for 10 s. Arms: native (no
# interception) vs protected (B1 preload + daemon). Metrics: attempts,
# success/fail, aggregate throughput, Jain fairness, creation P50/P99.
set -u
B=${MTRDMA_ROOT:-/opt/mtrdma}/build
BASE=/opt/mtrdma/unified_repro_20261216
CG=/sys/fs/cgroup/rdma/atc27_split_b
DEV=mlx5_2
DUR=10
RUN_ID=${RUN_ID:-exp57_manual}
OUT=$BASE/$RUN_ID
source <(grep '^PW=' /opt/mtrdma/sudo.env | sed 's/^PW=//' | tr -d '"' | sed 's/^/PW=/')
mkdir -p "$OUT"

gcc -O2 -o "$OUT/exp57_worker" "$BASE/exp57_worker.c" -libverbs || exit 70

cleanup() {
  sudo -n -p '' pkill -9 -f "tenant_manager_daemon$" 2>/dev/null || true
  pkill -9 -x exp57_worker 2>/dev/null || true
  sudo -n -p '' rm -f /dev/shm/rdma_intercept_shm_v* /dev/shm/rdma_intercept_binding_shm_v* /dev/shm/rdma_intercept_tenant_shm_v* /dev/shm/mtrdma_tenant_policy_v* /dev/shm/mtrdma_pace_* 2>/dev/null || true
  rmdir "$CG"/exp57t* 2>/dev/null || true
  echo "$DEV hca_handle=max hca_object=max" > "$CG/mrdereg_native_20261209/rdma.max" 2>/dev/null || true
  sleep 1
}

SUM="$OUT/exp57_summary.csv"
echo "arm,tenants,attempts,success,fail,agg_thr,min_thr,jain,p50_us,p99_us" > "$SUM"

ARMS=${ARMS:-"native protected"}
for arm in $ARMS; do
  for T in 64 100 128 192 256; do
    cleanup
    tag="${arm}_${T}t"
    for i in $(seq 1 "$T"); do mkdir -p "$CG/exp57t$i"; done

    if [[ "$arm" == "protected" ]]; then
      : > "$OUT/binding_$tag.conf"
      for i in $(seq 1 "$T"); do
        echo "/atc27_split_b/exp57t$i $i" >> "$OUT/binding_$tag.conf"
      done
      sudo -n -b env MTRDMA_BINDING_CONFIG="$OUT/binding_$tag.conf" "$B/tenant_manager_daemon" >"$OUT/${tag}_daemon.log" 2>&1
      sleep 2
      for i in $(seq 1 "$T"); do
        sudo -n env MTRDMA_BINDING_CONFIG="$OUT/binding_$tag.conf" "$B/tenant_manager" --create "$i" --name "exp57t$i" --quota 10,1000,65536 >>"$OUT/${tag}_create.log" 2>&1 || echo "create $i FAILED" >> "$OUT/${tag}_create.log"
      done
      # readiness before launching tenants (paper: quota 10 held by churn of 1 QP)
      for i in $(seq 1 "$T"); do
        for wi in $(seq 1 30); do
          sudo -n -p '' env MTRDMA_BINDING_CONFIG="$OUT/binding_$tag.conf" "$B/tenant_manager" --status "$i" >/dev/null 2>&1 && break
          sleep 0.5
        done
      done
      sleep 3
    fi

    pids=""
    for i in $(seq 1 "$T"); do
      if [[ "$arm" == "protected" ]]; then
        PRE="MTRDMA_BINDING_CONFIG=$OUT/binding_$tag.conf LD_PRELOAD=$B/librdma_intercept.so RDMA_INTERCEPT_ENABLE=1 RDMA_INTERCEPT_ENABLE_QP_CONTROL=1 RDMA_TENANT_ID=$i"
        ( cd "$CG/exp57t$i" && echo "$BASHPID" > cgroup.procs && exec env $PRE "$OUT/exp57_worker" --id="$i" --dur="$DUR" --dev="$DEV" --out="$OUT/${tag}_t${i}.csv" >"$OUT/${tag}_t${i}.log" 2>&1 ) &
      else
        ( cd "$CG/exp57t$i" && echo "$BASHPID" > cgroup.procs && exec "$OUT/exp57_worker" --id="$i" --dur="$DUR" --dev="$DEV" --out="$OUT/${tag}_t${i}.csv" >"$OUT/${tag}_t${i}.log" 2>&1 ) &
      fi
      pids="$pids $!"
      sleep 0.05
    done
    for p in $pids; do wait "$p" 2>/dev/null || true; done

    python3 - "$arm" "$T" "$OUT" "$tag" "$DUR" >> "$SUM" << 'PYEOF'
import sys, glob, statistics
arm, T, OUT, tag, DUR = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], int(sys.argv[5])
files = sorted(glob.glob(f"{OUT}/{tag}_t*.csv"))
att = ok = bad = 0; thrs = []; p50s = []; p99s = []
for f in files:
    rows = open(f).read().strip().splitlines()
    if len(rows) < 2: continue
    c = rows[1].split(",")
    att += int(c[1]); ok += int(c[2]); bad += int(c[3])
    thrs.append(float(c[4])); p50s.append(float(c[5])); p99s.append(float(c[6]))
n = len(thrs)
agg = sum(thrs)
jain = (agg * agg) / (n * sum(x * x for x in thrs)) if n and agg > 0 else 0.0
if n:
    print(f"{arm},{T},{att},{ok},{bad},{agg:.1f},{min(thrs):.2f},{jain:.6f},"
          f"{statistics.median(p50s):.2f},{statistics.median(p99s):.2f}")
else:
    print(f"{arm},{T},0,0,0,NA,NA,NA,NA,NA")
PYEOF
    echo "DONE $tag"
  done
done

cleanup
echo "DONE_EXP57"
