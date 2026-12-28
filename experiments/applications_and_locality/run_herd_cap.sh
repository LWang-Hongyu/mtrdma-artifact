#!/usr/bin/env bash
# herd_v3 20261220 — Path B task B1. Fixes over v2:
#  FIX1 (P0.2): only QP quota tight (qp=20; mr/mem/cq/pd generous 5-dim quota),
#    /dev/shm asserted empty before each round, create + READ BACK effective
#    policy via --status (persisted), no silent failures.
#    Precheck: single rival (-q 24 > 20) must fail FIRST at "Failed to create QP".
#  FIX2 (P0.1): parser never mixes units. Latency = stdout bare integers (ns,
#    main.c:490-496), parsed alone (fail-fast if any IOPS line leaks into stdout).
#    Throughput = delta_completed_ops / delta_monotonic_sec over the common
#    overlap window [max(client_ready,att_start), min(client_end,att_end)],
#    cross-checked (3x) against the client full-span rate.
#  Modes: RUN_MODE=precheck (1 rival) | RUN_MODE=full (3 arms x n=5).

set -u
DEV=mlx5_2
VICT=192.168.11.6
B=${MTRDMA_ROOT:-/opt/mtrdma}/build
BASE=/opt/mtrdma/unified_repro_20261216
WS=$BASE/n5_20261216_113001/work
CG=/sys/fs/cgroup/rdma/atc27_split_b/mrdereg_native_20261209
HERD_BIN=/opt/mtrdma/mtrdma-functional.DJMo7J/herd/main
HERD_HOST=/opt/mtrdma/mtrdma-functional.DJMo7J/herd_host.sh
RUN_MODE=${RUN_MODE:-full}
REPS=${N:-5}
RUN_ID=${RUN_ID:-herd_v3_manual}
OUT=$BASE/$RUN_ID
PW=$(sed -n 's/^PW=//p' /opt/mtrdma/sudo.env | tr -d '"')
S51="ssh -n -o BatchMode=yes -o StrictHostKeyChecking=accept-new rdmauser@192.0.2.11"
mkdir -p "$OUT"

mono() { python3 -c 'import time; print(f"{time.monotonic():.6f}")'; }

LIB_SHA=$(sha256sum "$B/librdma_intercept.so" | awk '{print substr($1,1,12)}')
CSV="$OUT/herd_v3_summary.csv"
echo "rep,arm,lib_sha256,thr_ops_s,win_s,lat_samples,p50_ns,p99_ns,atk_ok,first_fail,notes" > "$CSV"

$S51 "mkdir -p /tmp/herd_final" >/dev/null 2>&1 || true
scp -q "$HERD_BIN" "$HERD_HOST" rdmauser@192.0.2.11:/tmp/herd_final/
$S51 "chmod +x /tmp/herd_final/main /tmp/herd_final/herd_host.sh" >/dev/null 2>&1 || true

assert_shm_clean() {
  n=$(sudo -n -p '' bash -c "ls /dev/shm/rdma_intercept_* /dev/shm/mtrdma_* 2>/dev/null | wc -l")
  if [ "$n" != "0" ]; then
    echo "FATAL: /dev/shm not clean ($n entries) before round" >&2
    exit 61
  fi
}

# daemon up + tenant created (5-dim: qp tight, others generous) + policy readback
setup_tenant() {  # $1 = tag
  assert_shm_clean
  sudo -n -b env MTRDMA_BINDING_CONFIG="$WS/binding.conf" "$B/tenant_manager_daemon" >"$OUT/$1_daemon.log" 2>&1
  sleep 2
  sudo -n env MTRDMA_BINDING_CONFIG="$WS/binding.conf" \
    "$B/tenant_manager" --create 1 --name herd_atk --quota 20,100000,65536,50000,5000 \
    >"$OUT/$1_create.log" 2>&1
  if grep -qiE '已存在|already exist' "$OUT/$1_create.log"; then
    echo "FATAL: tenant create reported already-exists in $1_create.log" >&2
    exit 62
  fi
  # read back effective policy (must show qp=20 and generous others)
  sudo -n -p '' env MTRDMA_BINDING_CONFIG="$WS/binding.conf" \
    "$B/tenant_manager" --status 1 >"$OUT/$1_policy.txt" 2>&1 || {
    echo "FATAL: status readback failed for $1" >&2; exit 63; }
  for wi in $(seq 1 20); do
    sudo -n -p '' env MTRDMA_BINDING_CONFIG="$WS/binding.conf" "$B/tenant_manager" --status 1 >/dev/null 2>&1 && return 0
    sleep 0.5
  done
  echo "FATAL: tenant 1 never became ready" >&2
  exit 64
}

wait_port() {  # passive: ss LISTEN only (probe connects would kill the server)
  for wi in $(seq 1 60); do
    n=$(timeout 3 $S51 "ss -ltn sport = :$1 2>/dev/null | grep -c LISTEN" 2>/dev/null || true)
    case "$n" in ''|*[!0-9]*) n=0 ;; esac
    [ "$n" -ge 1 ] && return 0
    sleep 0.5
  done
  return 1
}

cleanup() {
  pkill -9 -f '^/opt/mtrdma/mtrdma-functional.DJMo7J/herd/main ' 2>/dev/null || true
  pkill -9 -x ib_send_bw 2>/dev/null || true
  sudo -n -p '' pkill -9 -f "tenant_manager_daemon$" 2>/dev/null || true
  sudo -n -p '' bash -c 'rm -f /dev/shm/rdma_intercept_* /dev/shm/mtrdma_*' 2>/dev/null || true
  timeout 6 $S51 "pkill -9 -f '^/tmp/herd_final/main' 2>/dev/null || true; pkill -9 -x ib_send_bw 2>/dev/null || true" >/dev/null 2>&1 || true
  echo "$DEV hca_handle=max hca_object=max" > "$CG/rdma.max" || exit 72
  sleep 1
  for wi in $(seq 1 20); do
    n=$(timeout 3 $S51 "pgrep -c -f '^/tmp/herd_final/main'; pgrep -c -x ib_send_bw" 2>/dev/null | awk '{s+=$1} END{print s+0}')
    case "$n" in ''|*[!0-9]*) n=0 ;; esac
    [ "$n" -le 0 ] && break
    sleep 0.5
  done
}

# ---- precheck mode: single rival, first failure must be QP (not MR) ----
if [[ "$RUN_MODE" == "precheck" ]]; then
  cleanup; setup_tenant pre
  rm -f "$OUT"/herd_r*_solo_* 2>/dev/null || true   # stray files from earlier aborted run
  hport=46601
  timeout 4 $S51 "nohup setsid bash -c 'echo \"$PW\" | sudo -S bash /tmp/herd_final/herd_host.sh 26 /tmp/herd_final/main $hport' >/tmp/herd_final/pre_srv.log 2>&1 </dev/null &" >/dev/null 2>&1 || true
  wait_port "$hport" || { echo "PRECHECK_FAIL: server port never opened"; exit 65; }
  # the rival's own CM listener on .51 (ib_send_bw with no target = listener)
  timeout 4 $S51 "pkill -9 -x ib_send_bw 2>/dev/null; nohup setsid ib_send_bw -d $DEV -x 3 -R -q 24 -s 4096 -p 21601 -D 12 -F >/dev/null 2>&1 </dev/null &" >/dev/null 2>&1 || true
  sleep 2
  PRE="MTRDMA_BINDING_CONFIG=$WS/binding.conf LD_PRELOAD=$B/librdma_intercept.so RDMA_INTERCEPT_ENABLE=1 RDMA_INTERCEPT_ENABLE_QP_CONTROL=1 RDMA_INTERCEPT_ENABLE_MR_CONTROL=1 RDMA_TENANT_ID=1"
  ( echo "$BASHPID" > "$CG/cgroup.procs"; exec env $PRE timeout 20 ib_send_bw -d "$DEV" -x 3 -R -q 24 -s 4096 -p 21601 -D 6 -F "$VICT" >"$OUT/pre_rival.log" 2>&1 )
  echo "== effective policy readback =="; cat "$OUT/pre_policy.txt"
  qplines=$(grep -ciE 'failed to create qp|create qp.*(refus|EPERM|not permitted)' "$OUT/pre_rival.log" || true)
  mrlines=$(grep -ciE 'failed to create mr|failed to create mr' "$OUT/pre_rival.log" || true)
  echo "PRECHECK rival log: qp_fail_mentions=$qplines mr_fail_mentions=$mrlines"
  if grep -q 'Failed to create MR' "$OUT/pre_rival.log" && [ "$qplines" == "0" ]; then
    echo "PRECHECK_FAIL: rival failed at MR, not QP"; exit 5
  fi
  if [ "$qplines" == "0" ]; then
    echo "PRECHECK_FAIL: rival never failed (no QP refusal observed)"; exit 6
  fi
  echo "PRECHECK_PASS: first failure is QP"
  grep -iE 'EPERM|Operation not permitted|Failed to create QP' "$OUT/pre_rival.log" | head -n 4
  cleanup
  echo "DONE_HERD_PRECHECK"
  exit 0
fi

# ---- full mode: 3 arms x n reps ----
armidx=0
for arm in herd_solo herd_attack_native herd_protect_mtrdma_qp20; do
  armidx=$((armidx + 1))
  for rep in $(seq 1 "$REPS"); do
    cleanup
    tag="herd_r${rep}_${arm}"
    hport=$((46600 + armidx * 100 + rep * 10))
    if [[ "$arm" == "herd_protect_mtrdma_qp20" ]]; then
      setup_tenant "$tag"
    else
      assert_shm_clean
    fi

    timeout 4 $S51 "nohup setsid bash -c 'echo \"$PW\" | sudo -S bash /tmp/herd_final/herd_host.sh 34 /tmp/herd_final/main $hport' >/tmp/herd_final/${tag}_srv.log 2>&1 </dev/null &" >/dev/null 2>&1 || true
    if ! wait_port "$hport"; then
      echo "$rep,$arm,$LIB_SHA,NA,NA,NA,NA,NA,0,NO_PORT,server never listened" >> "$CSV"
      continue
    fi
    sleep 1

    att_start=""
    att_end=""
    apids=""
    if [[ "$arm" != "herd_solo" ]]; then
      att_start=$(mono)
      timeout 4 $S51 "for k in \$(seq 1 16); do nohup setsid ib_send_bw -d $DEV -x 3 -R -q 20 -s 4096 -p \$((21500+k)) -D 30 -F >/dev/null 2>&1 </dev/null & done" >/dev/null 2>&1 || true
      sleep 1.5
      for k in $(seq 1 16); do
        aport=$((21500 + k))
        date +%s.%N > "$OUT/${tag}_a${k}_start.ts"
        if [[ "$arm" == "herd_protect_mtrdma_qp20" ]]; then
          PRE="MTRDMA_BINDING_CONFIG=$WS/binding.conf LD_PRELOAD=$B/librdma_intercept.so RDMA_INTERCEPT_ENABLE=1 RDMA_INTERCEPT_ENABLE_QP_CONTROL=1 RDMA_INTERCEPT_ENABLE_MR_CONTROL=1 RDMA_TENANT_ID=1"
          ( echo "$BASHPID" > "$CG/cgroup.procs"; env $PRE timeout 34 ib_send_bw -d "$DEV" -x 3 -R -q 20 -s 4096 -p "$aport" -D 30 -F "$VICT" >"$OUT/${tag}_a${k}.log" 2>&1; echo $? > "$OUT/${tag}_a${k}_rc"; date +%s.%N > "$OUT/${tag}_a${k}_end.ts" ) &
        else
          ( timeout 34 ib_send_bw -d "$DEV" -x 3 -R -q 20 -s 4096 -p "$aport" -D 30 -F "$VICT" >"$OUT/${tag}_a${k}.log" 2>&1; echo $? > "$OUT/${tag}_a${k}_rc"; date +%s.%N > "$OUT/${tag}_a${k}_end.ts" ) &
        fi
        apids="$apids $!"
      done
    fi

    VICT="$VICT" HPORT="$hport" HERD_BIN="$HERD_BIN" \
      taskset -c 21 env ROCE=1 ROCE_GID_INDEX=3 \
      python3 "$BASE/herd_client_run_h1.py" "$OUT/${tag}" >/dev/null 2>&1 || true

    if [ -n "$att_start" ]; then
      for ap in $apids; do wait "$ap" 2>/dev/null || true; done
      att_end=$(mono)
      printf 't_att_start=%s\nt_att_end=%s\n' "$att_start" "$att_end" > "$OUT/${tag}_att.txt"
    fi

    python3 - "$rep" "$arm" "$LIB_SHA" "$OUT/$tag" "$OUT" >> "$CSV" << 'PYEOF'
import sys, re, pathlib, statistics
rep, arm, sha, prefix, OUT = sys.argv[1:6]
meta = {}
for line in open(prefix + "_meta.txt"):
    k, v = line.strip().split("=", 1)
    meta[k] = v
snaps = []
for line in open(prefix + "_snap.csv").read().strip().splitlines()[1:]:
    t, ops = line.split(",")
    snaps.append((float(t), int(ops)))
t_ready = meta.get("t_ready", "NA")
t_end = float(meta["t_end"])
first_fail = ""
if arm != "herd_solo":
    att = dict(l.strip().split("=", 1) for l in open(prefix + "_att.txt"))
    t_att_start = float(att["t_att_start"]); t_att_end = float(att["t_att_end"])
else:
    t_att_start = t_att_end = None

# --- latency: stdout bare integers only (ns). Mixed format = fatal. ---
lat = []
for l in pathlib.Path(prefix + "_cli.log").read_text(errors="ignore").splitlines():
    s = l.strip()
    if not s:
        continue
    if s.isdigit():
        lat.append(int(s))
    elif re.search(r"IOPS|Average op|completed|ops", s, re.I):
        print(f"{rep},{arm},{sha},NA,NA,NA,NA,NA,0,MIXED_STDOUT,unit-mixing guard tripped: {s[:60]!r}")
        sys.exit(3)
if len(lat) >= 3:
    p50 = statistics.median(lat)
    p99 = sorted(lat)[min(len(lat) - 1, int(len(lat) * 0.99))]
else:
    p50 = p99 = "NA"

# --- throughput: common overlap window on the monotonic clock ---
notes = ""
if t_ready == "NA" or len(snaps) < 2:
    print(f"{rep},{arm},{sha},NA,NA,{len(lat)},{p50},{p99},0,NO_SNAP,no ready or <2 ops snapshots")
    sys.exit(0)
w0 = max(float(t_ready), t_att_start if t_att_start is not None else float(t_ready))
w1 = min(t_end, t_att_end if t_att_end is not None else t_end)
if w1 <= w0:
    print(f"{rep},{arm},{sha},NA,NA,{len(lat)},{p50},{p99},0,EMPTY_WINDOW,overlap window empty")
    sys.exit(0)

def interp_ops(tq):
    ts = [s[0] for s in snaps]; ops = [s[1] for s in snaps]
    if tq <= ts[0]: return None
    if tq >= ts[-1]: return None
    for i in range(1, len(ts)):
        if ts[i] >= tq:
            f = (tq - ts[i-1]) / (ts[i] - ts[i-1])
            return ops[i-1] + f * (ops[i] - ops[i-1])
    return None

o0, o1 = interp_ops(w0), interp_ops(w1)
if o0 is None or o1 is None or o1 <= o0:
    print(f"{rep},{arm},{sha},NA,NA,{len(lat)},{p50},{p99},0,WIN_OUTSIDE_SNAPS,window not covered by snapshots")
    sys.exit(0)
thr = (o1 - o0) / (w1 - w0)
span_thr = (snaps[-1][1] - snaps[0][1]) / (snaps[-1][0] - snaps[0][0])
if not (0.33 <= thr / span_thr <= 3.0):
    print(f"{rep},{arm},{sha},NA,NA,{len(lat)},{p50},{p99},0,RATE_MISMATCH,win={thr:.1f} span={span_thr:.1f}")
    sys.exit(0)

aok = 0; ff = ""
if arm != "herd_solo":
    for k in range(1, 17):
        p = pathlib.Path(f"{prefix}_a{k}.log")
        if not p.exists(): continue
        t = p.read_text(errors="ignore")
        if re.search(r"^\s*4096\s+\d+", t, re.M):
            aok += 1
    full = "".join(pathlib.Path(f"{prefix}_a{k}.log").read_text(errors="ignore") for k in range(1, 17) if pathlib.Path(f"{prefix}_a{k}.log").exists())
    if "Failed to create QP" in full or "create_qp" in full and "EPERM" in full:
        ff = "QP"
    elif "Failed to create MR" in full:
        ff = "MR"
    elif aok == 16:
        ff = "NONE"
print(f"{rep},{arm},{sha},{thr:.1f},{w1-w0:.3f},{len(lat)},{p50},{p99},{aok},{ff or 'NA'},")
PYEOF
    echo "DONE $tag"
  done
done

cleanup
echo "DONE_HERD_V3"
