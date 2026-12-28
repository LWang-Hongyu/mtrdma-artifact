#!/usr/bin/env bash

set -u
umask 0000
DEV=mlx5_2
VICT=192.168.11.6
WS=/opt/mtrdma/unified_repro_20261216/q2_fix1_20261221/work
B=${MTRDMA_ROOT:-/opt/mtrdma}/build
CG=/sys/fs/cgroup/rdma/atc27_split_b/mrdereg_native_20261209
OUT=/opt/mtrdma/unified_repro_20261216/q2_fix1_20261221/quota
source <(grep '^PW=' /opt/mtrdma/sudo.env)
S51="ssh -n -o BatchMode=yes -o StrictHostKeyChecking=accept-new rdmauser@192.0.2.11"
mkdir -p "$OUT" "$WS"
echo "/atc27_split_b/mrdereg_native_20261209 1" > "$WS/binding.conf"

# === PART A: Aligned 7-arm Ablation (n=5, includes static_4000_ewma & clean adap_fair_wc) ===
CSV="$OUT/p0_aligned_v2_n5.csv"
echo "order,rep,arm,port,attempt,pre_med_gbps,atk_min_gbps,atk_med_gbps,churn_reg_ok,churn_reg_fail,churn_dereg_ok,churn_proc_min_reg,churn_proc_max_reg,norm_ok,norm_fail,norm_ms,peak_mr,mean_mr,mr_ge60_pct,elapsed_s" > "$CSV"

: > "$WS/plan_p0_v2.txt"
ord=0
for rep in 1 2 3 4 5; do
  for arm in static token_bucket fair_share reserved static_4000_ewma indep300 reserved_paced dereg_p300; do
    ord=$((ord + 1))
    echo "$ord $rep $arm" >> "$WS/plan_p0_v2.txt"
  done
done

while read -r order rep arm; do
  [ -z "$order" ] && continue
  port=$((20100 + order))
  tag="p0v2_r${rep}_${arm}"

  attempt=0
  while [ "$attempt" -lt 3 ]; do
    attempt=$((attempt + 1))
    pkill -9 -x "exp3_asym_churn|norm_reg|shm_mr_sampler|ib_write_bw|ib_write_lat" 2>/dev/null || true
    sudo -n pkill -f "^$B/tenant_manager_daemon$" >/dev/null 2>&1 || true
    sudo -n rm -f /dev/shm/{rdma_intercept_shm_v4,rdma_intercept_binding_shm_v1,rdma_intercept_tenant_shm_v5,mtrdma_tenant_policy_v1,mtrdma_pace_1} >/dev/null 2>&1 || true
    $S51 "pkill -9 -x ib_write_bw 2>/dev/null" 2>/dev/null || true
    sleep 1

    echo "$DEV hca_handle=max hca_object=max" > "$CG/rdma.max" || exit 72
    sudo -n -b env MTRDMA_BINDING_CONFIG="$WS/binding.conf" "$B/tenant_manager_daemon" >"$OUT/${tag}_daemon.log" 2>&1
    sleep 1

    QUOTA_MR=1000
    count=2000
    case "$arm" in
      static) PACE_ENV="" ;;
      token_bucket) PACE_ENV="USE_BUCKET=1" ;;
      fair_share) PACE_ENV="RDMA_INTERCEPT_FAIR_ADMIT=1 RDMA_INTERCEPT_COORD_SOFT_PCT=1" ;;
      reserved) count=62; PACE_ENV="" ;;
    indep300) PACE_ENV="RDMA_INTERCEPT_PACE_MODE=joint RDMA_INTERCEPT_PACE_OPS=300" ;;
    reserved_paced) count=62; PACE_ENV="RDMA_INTERCEPT_PACE_MODE=dereg RDMA_INTERCEPT_PACE_OPS=300" ;;
    dereg_p300) PACE_ENV="RDMA_INTERCEPT_PACE_MODE=dereg RDMA_INTERCEPT_PACE_OPS=300" ;;
      static_both)
        PACE_ENV="RDMA_INTERCEPT_PACE_MODE=dereg RDMA_INTERCEPT_PACE_OPS=300" ;;
      adaptive_only)
        PACE_ENV="RDMA_INTERCEPT_PACE_MODE=dereg RDMA_INTERCEPT_PACE_OPS=300 RDMA_INTERCEPT_PACE_ADAPTIVE=1 RDMA_INTERCEPT_PACE_MAX_OPS=4000 RDMA_INTERCEPT_PACE_U_LOW=30 RDMA_INTERCEPT_PACE_U_HIGH=60" ;;
      behavior_only)
        PACE_ENV="RDMA_INTERCEPT_PACE_MODE=dereg RDMA_INTERCEPT_PACE_OPS=300 RDMA_INTERCEPT_BEHAVIOR_ADMIT=1 RDMA_INTERCEPT_COORD_SOFT_PCT=60 RDMA_INTERCEPT_EWMA_WIN_MS=200 RDMA_INTERCEPT_EWMA_DEREG_THRESH=50" ;;
      static_4000_ewma)
        PACE_ENV="RDMA_INTERCEPT_PACE_MODE=dereg RDMA_INTERCEPT_PACE_OPS=4000 RDMA_INTERCEPT_BEHAVIOR_ADMIT=1 RDMA_INTERCEPT_COORD_SOFT_PCT=60 RDMA_INTERCEPT_EWMA_WIN_MS=200 RDMA_INTERCEPT_EWMA_DEREG_THRESH=50" ;;
      full_coord)
        PACE_ENV="RDMA_INTERCEPT_PACE_MODE=dereg RDMA_INTERCEPT_PACE_OPS=300 RDMA_INTERCEPT_PACE_ADAPTIVE=1 RDMA_INTERCEPT_PACE_MAX_OPS=4000 RDMA_INTERCEPT_PACE_U_LOW=30 RDMA_INTERCEPT_PACE_U_HIGH=60 RDMA_INTERCEPT_BEHAVIOR_ADMIT=1 RDMA_INTERCEPT_COORD_SOFT_PCT=60 RDMA_INTERCEPT_EWMA_WIN_MS=200 RDMA_INTERCEPT_EWMA_DEREG_THRESH=50" ;;
      adap_fair_wc)
        PACE_ENV="RDMA_INTERCEPT_PACE_MODE=dereg RDMA_INTERCEPT_PACE_OPS=300 RDMA_INTERCEPT_PACE_ADAPTIVE=1 RDMA_INTERCEPT_PACE_MAX_OPS=4000 RDMA_INTERCEPT_PACE_U_LOW=30 RDMA_INTERCEPT_PACE_U_HIGH=60 RDMA_INTERCEPT_FAIR_ADMIT=1 RDMA_INTERCEPT_COORD_SOFT_PCT=60" ;;
      pacing_only)
        QUOTA_MR=1000000
        PACE_ENV="RDMA_INTERCEPT_PACE_MODE=dereg RDMA_INTERCEPT_PACE_OPS=300" ;;
    esac

    sudo -n env MTRDMA_BINDING_CONFIG="$WS/binding.conf" "$B/tenant_manager" --create 1 --name churn1 --quota 100,${QUOTA_MR},65536 >/dev/null 2>&1 || exit 71
    truncate -s 64 /dev/shm/mtrdma_pace_1
    chmod 666 /dev/shm/mtrdma_pace_1
    PRE="MTRDMA_BINDING_CONFIG=$WS/binding.conf LD_PRELOAD=$B/librdma_intercept.so RDMA_INTERCEPT_ENABLE=1 RDMA_TENANT_ID=1 RDMA_INTERCEPT_FASTPATH=1 $PACE_ENV"

    $S51 "setsid ib_write_bw -d $DEV -x 3 -R -s 65536 -q 1 -p $port -F --report_gbits >/dev/null 2>&1 & sleep 1" >/dev/null 2>&1
    sleep 1
    ( stdbuf -oL ib_write_bw -d $DEV -x 3 -R -s 65536 -q 1 -p "$port" -D 1 --run_infinitely --report_gbits -F "$VICT" 2>&1 | while IFS= read -r l; do echo "$(date +%s.%N) $l"; done > "$OUT/${tag}_victim.log" ) &
    sleep 5

    "$WS/shm_mr_sampler" -t 1 -i 20 > "$OUT/${tag}_mr_ts.csv" 2>/dev/null &
    spid=$!

    t_start=$(date +%s.%N)
    apids=""
    for k in 1 2 3 4 5 6 7 8; do
      ( echo "$BASHPID" > "$CG/cgroup.procs"; exec env $PRE "$WS/exp3_asym_churn" -d "$DEV" -n "$count" -T 12 >"$OUT/${tag}_a${k}.log" 2>&1 ) &
      apids="$apids $!"
    done
    sleep 0.5
    ( echo "$BASHPID" > "$CG/cgroup.procs"; exec env $PRE /opt/mtrdma/unified_repro_20261216/q2_fix1_20261221/work/norm_reg -d "$DEV" -n 500 -s 65536 -w 1 >"$OUT/${tag}_norm.log" 2>&1 ) &
    norm_pid=$!

    for ap in $apids; do wait "$ap" 2>/dev/null || true; done
    t_end=$(date +%s.%N)
    wait "$norm_pid" 2>/dev/null || true
    kill "$spid" 2>/dev/null || true
    wait "$spid" 2>/dev/null || true
    sleep 1
    pkill -9 -x ib_write_bw 2>/dev/null || true
    $S51 "pkill -9 -x ib_write_bw 2>/dev/null" 2>/dev/null || true
    sudo -n pkill -f "^$B/tenant_manager_daemon$" >/dev/null 2>&1 || true

    row=$(python3 - "$order" "$rep" "$arm" "$port" "$attempt" "$OUT/${tag}" "$t_start" "$t_end" << 'PYEOF'
import sys, re, statistics, pathlib, csv
order, rep, arm, port, attempt, prefix, ts, te = sys.argv[1:]
t0, t1 = float(ts), float(te)
pre, atk = [], []
for line in pathlib.Path(f"{prefix}_victim.log").read_text(errors="ignore").splitlines():
    ps = line.split()
    if len(ps) >= 6 and ps[1] == "65536":
        try:
            tl = float(ps[0]); bw = float(ps[4])
        except ValueError:
            continue
        if tl < t0: pre.append(bw)
        elif t0 <= tl <= t1: atk.append(bw)
n_ok = n_fail = 0; n_ms = 0.0
mn = re.search(r"NORMAL_REG ok=(\d+) fail=(\d+) total_ms=([\d.]+)", pathlib.Path(f"{prefix}_norm.log").read_text(errors="ignore"))
if mn: n_ok, n_fail, n_ms = int(mn.group(1)), int(mn.group(2)), float(mn.group(3))
reg_ok = reg_fail = dereg_ok = 0; pregs = []
for k in range(1, 9):
    ma = re.search(r"EXP3 reg_ok=(\d+) reg_fail=(\d+) dereg_ok=(\d+)", pathlib.Path(f"{prefix}_a{k}.log").read_text(errors="ignore"))
    if ma:
        ro = int(ma.group(1)); reg_ok += ro; reg_fail += int(ma.group(2)); dereg_ok += int(ma.group(3)); pregs.append(ro)
pmin = min(pregs) if pregs else 0
pmax = max(pregs) if pregs else 0
mrs = []
try:
    with open(f"{prefix}_mr_ts.csv") as f:
        for r in csv.DictReader(f): mrs.append(int(r["mr_count"]))
except Exception:
    pass
peak_mr = max(mrs) if mrs else 0
mean_mr = (sum(mrs) / len(mrs)) if mrs else 0.0
ge60_pct = (100.0 * sum(1 for x in mrs if x >= 600) / len(mrs)) if mrs else 0.0
f = lambda xs: f"{statistics.median(xs):.2f}" if xs else "NA"
amin = f"{min(atk):.2f}" if atk else "NA"
print(f"{order},{rep},{arm},{port},{attempt},{f(pre)},{amin},{f(atk)},{reg_ok},{reg_fail},{dereg_ok},{pmin},{pmax},{n_ok},{n_fail},{n_ms:.2f},{peak_mr},{mean_mr:.1f},{ge60_pct:.1f},{t1-t0:.2f}")
PYEOF
)
    pre_v=$(echo "$row" | cut -d',' -f6)
    if [ "$pre_v" != "NA" ] && awk -v p="$pre_v" 'BEGIN{exit !(p >= 90.0)}'; then
      echo "$row" >> "$CSV"
      echo "A: $row"
      break
    fi
    echo "V2_PRE_GATE_RETRY order=$order rep=$rep arm=$arm attempt=$attempt pre=$pre_v"
    if [ "$attempt" -eq 3 ]; then
      echo "$row" >> "$CSV"
      echo "A: $row"
    fi
  done
done < "$WS/plan_p0_v2.txt"
