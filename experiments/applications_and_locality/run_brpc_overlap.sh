#!/usr/bin/env bash
# b3_brpc.sh 20261220 — Path B task B3.2: does the bRPC neighbor actually hit
# EPERM at the 8-QP cap? Two sources of truth:
#  (a) existing n5-run neighbor_mtrdma_1x4_qp8 logs: count refusal mentions;
#  (b) one fresh confirmation round (same harness params).
set -u
B=${MTRDMA_ROOT:-/opt/mtrdma}/build
BASE=/opt/mtrdma/unified_repro_20261216
WS=$BASE/n5_20261216_113001/work
CG=/sys/fs/cgroup/rdma/atc27_split_b/mrdereg_native_20261209
DEV=mlx5_2
RUN_ID=${RUN_ID:-b3_brpc_manual}
OUT=$BASE/$RUN_ID
PW=$(sed -n 's/^PW=//p' /opt/mtrdma/sudo.env | tr -d '"')
S51="ssh -n -o BatchMode=yes rdmauser@192.0.2.11"
mkdir -p "$OUT"

echo "== (a) existing n5-run evidence =="
OLD=$BASE/n5_20261216_113001/brpc
ls "$OLD" 2>/dev/null | grep -c 'neighbor_mtrdma_1x4_qp8.*_b.log' || true
tot=0
for f in "$OLD"/brpc_r*_neighbor_mtrdma_1x4_qp8_b.log; do
  [ -f "$f" ] || continue
  c=$(grep -ciE 'EPERM|Operation not permitted' "$f" || true)
  q=$(grep -ciE 'QP|qp' "$f" | head -n1)
  tot=$((tot + c))
done
echo "total_eperm_mentions_across_neighbor_logs=$tot"

echo "== (b) fresh single confirmation round =="
sudo -n -p '' pkill -9 -f "tenant_manager_daemon$" 2>/dev/null || true
pkill -9 -x brpc-client 2>/dev/null || true
sudo -n -p '' rm -f /dev/shm/rdma_intercept_* /dev/shm/mtrdma_*
echo "$DEV hca_handle=max hca_object=max" > "$CG/rdma.max" || exit 72

timeout 6 $S51 "pkill -9 -u why -f '^./server -port=48300 ' 2>/dev/null; sleep 0.3; cd /opt/mtrdma/mtrdma-brpc-preflight-kimi-20261125/example-build-clean && nohup setsid taskset -c 10 ./server -port=48300 -use_rdma=true -rdma_device=mlx5_2 >/tmp/atc27_brpc_srv_48300.log 2>&1 </dev/null &" >/dev/null 2>&1 || true
sleep 3

sudo -n -b env MTRDMA_BINDING_CONFIG="$WS/binding.conf" "$B/tenant_manager_daemon" >"$OUT/daemon.log" 2>&1
sleep 2
sudo -n env MTRDMA_BINDING_CONFIG="$WS/binding.conf" \
  "$B/tenant_manager" --create 1 --name brpc_b --quota 8,1000,65536 >"$OUT/create.log" 2>&1
sudo -n -p '' env MTRDMA_BINDING_CONFIG="$WS/binding.conf" "$B/tenant_manager" --status 1 >"$OUT/policy.txt" 2>&1
sleep 1

PRE_MTR="MTRDMA_BINDING_CONFIG=$WS/binding.conf LD_PRELOAD=$B/librdma_intercept.so RDMA_INTERCEPT_ENABLE=1 RDMA_INTERCEPT_ENABLE_QP_CONTROL=1 RDMA_INTERCEPT_ENABLE_MR_CONTROL=1 RDMA_INTERCEPT_MAX_SEND_WR_LIMIT=16384 RDMA_INTERCEPT_MAX_RECV_WR_LIMIT=16384 RDMA_TENANT_ID=1 RDMA_INTERCEPT_FASTPATH=1"
( echo "$BASHPID" > "$CG/cgroup.procs"; ulimit -n 65535; export LD_LIBRARY_PATH=/opt/mtrdma/libs; exec env $PRE_MTR taskset -c 14 /opt/mtrdma/brpc-client -servers=192.0.2.11:48300 -dummy_port=49600 -use_rdma=true -rdma_device=mlx5_2 -connection_type=pooled -thread_num=1 -queue_depth=4 -attachment_size=64 -test_seconds=14 -expected_qps=8000 -rpc_timeout_ms=2000 -rdma_prepared_qp_cnt=2 >"$OUT/neighbor.log" 2>&1 )
echo "NEIGHBOR_RC=$?"

eperm=$(grep -ciE 'EPERM|Operation not permitted' "$OUT/neighbor.log" || true)
qpok=$(grep -ciE 'create_qp.*ok|rdma_created' "$OUT/neighbor.log" || true)
thr=$(grep -oE 'Total qps=[0-9]+|qps [0-9]+' "$OUT/neighbor.log" | head -n 3)
echo "fresh_round: eperm_mentions=$eperm thr_lines=[$thr]"
echo "verdict: $([ "$eperm" == "0" ] && echo 'NO_EPERM_neighbor_under_8QP_cap — paper deletes reuse-after-refusal inference' || echo 'EPERM_OBSERVED')"

sudo -n -p '' pkill -9 -f "tenant_manager_daemon$" 2>/dev/null || true
echo "DONE_B3_BRPC"
