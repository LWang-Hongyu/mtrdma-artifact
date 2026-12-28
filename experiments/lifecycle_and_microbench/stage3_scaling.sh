#!/usr/bin/env bash
# stage3_driver.sh — unified full retest on SHA256SUMS.final (Fix#0+Fix#1).
# Order: Q1 -> Q2 -> Q3 (HERD/bRPC/CM) -> Q4 (MR ledger / density / write11)
#        -> recovery & fallback citations. flock --close serial throughout.
set -u
B=${MTRDMA_ROOT:-/opt/mtrdma}
BASE=/opt/mtrdma/unified_repro_20261216
WS=$BASE/n5_20261216_113001/work
PW=$(sed -n 's/^PW=//p' /opt/mtrdma/sudo.env | tr -d '"')
TS=fix1_20261221
OUTROOT=$BASE/stage3_$TS
mkdir -p "$OUTROOT"
export SUITE_LOCK=1

sweep() {
  sudo -n -p '' pkill -9 -f "tenant_manager_daemon$" 2>/dev/null || true
  pkill -9 -x ib_send_bw 2>/dev/null || true; pkill -9 -x ib_write_bw 2>/dev/null || true
  pkill -9 -x brpc-client 2>/dev/null || true; pkill -9 -x exp57_worker 2>/dev/null || true
  sudo -n -p '' bash -c 'rm -f /dev/shm/rdma_intercept_* /dev/shm/mtrdma_*' 2>/dev/null || true
  for c in /sys/fs/cgroup/rdma/atc27_split_b/exp57t* /sys/fs/cgroup/rdma/atc27_split_b/exp3t*; do
    [ -d "$c" ] && rmdir "$c" 2>/dev/null
  done
  sleep 1
}

preflight() { # $1 = run dir
  mkdir -p "$1"
  ( cd "$B/build" && sha256sum -c "$BASE/SHA256SUMS.final" > "$1/preflight_sha256.txt" 2>&1 ) || exit 74
  cat "$1/preflight_sha256.txt"
}

stage() { # $1 name, $2 cmd
  local name="$1"; shift
  echo "=== S3 stage $name start $(date +%H:%M:%S) ==="
  sweep
  flock --close -w 60 /tmp/mtrdma_exp.lock bash -c "$*" > "$OUTROOT/$name.log" 2>&1
  local rc=$?
  echo "S3_${name}_RC=$rc"
  tail -n 5 "$OUTROOT/$name.log"
}

preflight "$OUTROOT/root_preflight_sha256.txt"

stage q1    "cd $BASE && N=5 RUN_ID=q1_$TS bash run_unified_suite.sh q1 && python3 $BASE/validate.py $BASE/q1_$TS q1 5"
stage q2    "cd $BASE && N=5 RESULTS=$BASE/q2_$TS python3 prepare.py > /dev/null 2>&1 && sed -i '/^set -u\$/a umask 0000' $BASE/q2_$TS/work/quota.sh && sed -i -f /tmp/p0c_t6arms.sed $BASE/q2_$TS/work/quota.sh && bash -n $BASE/q2_$TS/work/quota.sh && N=5 bash $BASE/q2_$TS/work/quota.sh"
stage herd  "RUN_MODE=full N=5 RUN_ID=herd_v4_$TS bash $BASE/herd_v3.sh"
stage brpc  "N=5 RUN_ID=brpc_$TS bash $WS/brpc.sh"
stage cm    "RUN_ID=$TS bash -c 'source /opt/mtrdma/unified_repro_20261216/n5_20261216_113001/work/joint.sh; bash /opt/mtrdma/unified_repro_20261216/n5_20261216_113001/work/progress.sh'"
stage mrlen "RUN_ID=s3q4a_$TS bash $BASE/s3_q4.sh"
stage dens  "RUN_ID=dens_$TS N=5 bash $BASE/exp57b.sh"

sweep
echo "=== packaging $(date +%H:%M:%S) ==="
cd "$BASE"
tar -czf stage3_$TS.tar.gz \
  q1_$TS q2_$TS herd_v4_$TS brpc_$TS dens_$TS s3q4a_$TS \
  stage3_$TS 2>/dev/null || tar -czf stage3_$TS.tar.gz stage3_$TS
mkdir -p /opt/mtrdma/paper_evidence_archive_20261218/stage3_$TS
cp stage3_$TS.tar.gz /opt/mtrdma/paper_evidence_archive_20261218/stage3_$TS/
sha256sum stage3_$TS.tar.gz
echo "=== cleancheck .53 =="
n=$(ls /dev/shm/ | grep -cE 'rdma_intercept|mtrdma'); echo "shm=$n"
pgrep -c -x tenant_manager_daemon 2>/dev/null || echo "active=0"
ls /sys/fs/cgroup/rdma/atc27_split_b/ | grep -cE 'exp57t|exp3t|p0a_probe|p0a_qpstop' || echo "cg=0"
echo "=== cleancheck .51 ==="
bash /tmp/p0c_clean51.sh 2>/dev/null; echo CLEAN51_DONE
echo "STAGE3_DONE $TS"
