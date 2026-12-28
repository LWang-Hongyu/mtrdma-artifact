#!/bin/bash
set -eo pipefail
cd /opt/mtrdma/unified_repro_20261216
export N=${N:-5}
export RESULTS="$PWD/${RUN_ID:-run_$(date +%Y%m%d_%H%M%S)}"
B=${MTRDMA_ROOT:-/opt/mtrdma}/build
CG=/sys/fs/cgroup/rdma/atc27_split_b/mrdereg_native_20261209
WS=$RESULTS/work
exec 9>/tmp/mtrdma_exp.lock
flock -n 9 || { echo "SUITE_LOCKED holder: $(fuser -v /tmp/mtrdma_exp.lock 2>&1 | tr '\n' ' ')"; exit 73; }
export SUITE_LOCK=1
for f in *.sh; do bash -n "$f";done
(cd "$B"; sha256sum -c /opt/mtrdma/unified_repro_20261216/SHA256SUMS.final)
bash compile.sh
./pending > /tmp/u16pending.log 2>&1
[[ ! -e "$RESULTS" ]] || exit 74
python3 prepare.py
cp SHA256SUMS.final "$RESULTS/"
ssh -n -o BatchMode=yes rdmauser@192.0.2.11 'test -x /opt/mtrdma/mtrdma-typed-proof.l50iCs/working_set'
audit(){ bash cleancheck.sh && ssh rdmauser@192.0.2.11 'bash -s' < cleancheck.sh; }
audit | tee "$RESULTS/before.log"
[[ $1 != check ]] || exit 0
source <(grep '^PW=' /opt/mtrdma/sudo.env)
admin(){ printf '%s\n' "$PW" | sudo -S -p '' "$@"; }
teardown(){
 admin pkill -TERM -f "^$B/tenant_manager_daemon$" || true
 sleep .5
 admin rm -f /dev/shm/{rdma_intercept_binding_shm_v1,rdma_intercept_shm_v4,rdma_intercept_tenant_shm_v5,mtrdma_tenant_policy_v1,mtrdma_pace_1}
 echo "mlx5_2 hca_handle=max hca_object=max" > "$CG/rdma.max"
}
finish(){
 teardown
 audit | tee "$RESULTS/after.log"
}
trap finish EXIT
trap 'exit 130' INT TERM
ulimit -c 0
stage(){
 echo "$(date -Is) $1"
 # PATCH_INJECT 20261216 zcode: deterministic herd harness fix (readiness waits);
 # replaces the generated script after prepare, before exec, when a patch exists.
 if [[ "$1" == herd && -f "/tmp/herd_patched_${RUN_ID}.sh" ]]; then
  sed "s/n5_20261216_113001/${RUN_ID}/g" "/tmp/herd_patched_${RUN_ID}.sh" > "$WS/herd.sh"
 fi
 timeout --kill-after=25s 100m bash "$WS/$1.sh" >"$RESULTS/$1.log" 2>&1
 teardown
}
case ${1:-all} in all|q1|q2|q3|q4|p0a) ;; *) exit 64;; esac
if [[ ${1:-all} =~ ^(all|q1)$ ]];then
 source ./witness.sh
 stage equal
fi
if [[ ${1:-all} =~ ^(all|q2)$ ]];then stage verbs; stage quota;fi
if [[ ${1:-all} =~ ^(all|q3)$ ]];then
 stage herd; stage qp; stage progress; stage brpc
 python3 http.py "$RESULTS/brpc"
fi
if [[ ${1:-all} =~ ^(all|q4)$ ]];then
 for rep in $(seq 1 "$N");do
  d=$RESULTS/q4_$rep
  MULTI=1 bash quick.sh "$d"
  ./pending >"$d/pending.log" 2>&1
 done
fi
if [[ ${1:-all} == p0a ]];then
 for rep in $(seq 1 "$N");do
  bash p0a.sh "$RESULTS/p0a_$rep"
 done
fi
python3 validate.py "$RESULTS" "${1:-all}" "$N"
