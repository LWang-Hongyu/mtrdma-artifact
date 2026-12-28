#!/bin/bash
set -euo pipefail
cd /opt/mtrdma/hpdc_supp_20261224
exec 9>/tmp/mtrdma_exp.lock
flock -n 9 || exit 73
R=/opt/mtrdma/unified_repro_20261216
B=${MTRDMA_ROOT:-/opt/mtrdma}/build
SO=$B/librdma_intercept.so
H=$(sha256sum "$SO" | cut -d' ' -f1)
[[ $H == ceda4efadfaf6a39959fb44c6be45f2cfff440810145246e07d39f00b482b56d ]]
(cd "$B"; sha256sum -c "$R/SHA256SUMS.final"; sha256sum "$SO" tenant_manager tenant_manager_daemon)
CG=/sys/fs/cgroup/rdma/atc27_split_b/mrdereg_native_20261209
peer(){ timeout 8 ssh -o BatchMode=yes -o ConnectTimeout=4 rdmauser@192.0.2.11 "$@"; }
check(){
  { cat "$R/cleancheck.sh"; echo "if ps -eo comm= | grep -E '^(ib_write_|ib_read_|qp)'; then exit 1; fi"; } > clean.sh
  bash clean.sh && peer bash -s <clean.sh
}
check || exit 74
for node in local remote; do
 meta='hostname; uname -r; ofed_info -s; ibv_devinfo -d mlx5_2 | head -15; ibdev2netdev; ip -4 -br addr | grep 192.168.11; ib_write_bw --version || test $? = 1'
 if [[ $node == local ]]; then bash -c "$meta"; else peer "$meta"; fi
done
source <(grep '^PW=' /opt/mtrdma/sudo.env)
admin(){ sudo -n "$@"; }
echo '/atc27_split_b/mrdereg_native_20261209 1' > binding.conf
export MTRDMA_BINDING_CONFIG="$PWD/binding.conf"
D=$1
mkdir "$D"
cd "$D"
csv=qpc_repro_$D.csv
echo rep,arm,victim_gbps,neighbor_gbps,total_gbps,qp_created,qp_denied,so_sha256,notes > "$csv"
managed=0
stop(){
  pkill -x -u "$USER" -f 'ib_(send|write)_bw .* -p 394[0-5] .*' || :
  peer "pkill -f -u why '^ib_(send|write)_bw .* -p 394[0-5] .*' || :" || :
  if ((managed)); then
    admin pkill -f "^$B/tenant_manager_daemon$" || :
    sleep 0.5
    admin rm -f /dev/shm/rdma_intercept_* /dev/shm/mtrdma_*
    managed=0
  fi
  sleep 1
}
finish(){
  rc=$?
  trap - EXIT
  set +e
  stop
  cd ..
  check || rc=75
  (cd "$B"; sha256sum -c "$R/SHA256SUMS.final") || rc=76
  exit "$rc"
}
trap finish EXIT
bw(){ awk -v s="$2" '$1==s && $4~/^[0-9.]+$/ {v=$4;n++} END{if(n!=1||v<=0)exit 1;print v}' "$1"; }
armrun(){
  tag=r${rep}_$arm
  echo "$(date -Is) $tag"
  if [[ $arm == protected ]]; then
    managed=1
    admin -b env MTRDMA_BINDING_CONFIG="$MTRDMA_BINDING_CONFIG" "$B/tenant_manager_daemon" > "$tag.daemon" 2>&1
    sleep 1
    # -R charges N+1 QPs (RDMA-CM adds one; see unified-final DIAGNOSIS 20261216):
    # ib_send_bw -R -q 20 needs QP quota 21, quota 20 EPERMs the 20th QP and
    # perftest core-dumps on the rdma_cm error path.
    admin env MTRDMA_BINDING_CONFIG="$MTRDMA_BINDING_CONFIG" "$B/tenant_manager" --create 1 --name qp_atk --quota 21,1000,65536 > "$tag.policy" 2>&1
  fi
  kmax=5
  if [[ $arm == solo ]]; then kmax=0; fi
  servers=''
  for ((k=0;k<=kmax;k++)); do
    if ((k)); then prog=ib_send_bw; size=512; q=20; dur=12; else prog=ib_write_bw; size=1048576; q=4; dur=8; fi
    args[$k]="$prog -d mlx5_2 -x 3 -R -q $q -s $size -p 394$k -D $dur -F --report_gbits"
    servers+="nohup setsid timeout 24 ${args[$k]} </dev/null >/tmp/hpdc24_${D}_${tag}_$k.log 2>&1 & "
  done
  peer "$servers"
  sleep 1
  for ((k=1;k<=kmax;k++)); do
    (
      if [[ $arm == protected ]]; then
        echo "$BASHPID" > "$CG/cgroup.procs"
        exec timeout 21 env LD_PRELOAD="$SO" RDMA_INTERCEPT_ENABLE=1 RDMA_INTERCEPT_ENABLE_QP_CONTROL=1 RDMA_INTERCEPT_ENABLE_MR_CONTROL=1 RDMA_TENANT_ID=1 ${args[$k]} 192.168.11.6
      else
        exec timeout 21 ${args[$k]} 192.168.11.6
      fi
    ) >"$tag.$k" 2>&1 &
    pid[$k]=$!
    if ((k==1)); then sleep 1.5; fi
  done
  sleep 1
  timeout 18 ${args[0]} 192.168.11.6 > "$tag.0" 2>&1
  v=$(bw "$tag.0" 1048576)
  n=0; made=0; denied=0
  for ((k=1;k<=kmax;k++)); do
    if wait "${pid[$k]}"; then
      x=$(bw "$tag.$k" 512)
      n=$(awk "BEGIN{printf \"%.4f\",$n+$x}")
      made=$((made+20))
    else
      [[ $arm == protected && $k -gt 1 ]]
      grep -q 'create rdma .*QP - Operation not permitted' "$tag.$k"
      denied=$((denied+1))
    fi
  done
  if [[ $arm == protected ]]; then [[ $made == 20 && $denied == 4 ]]; fi
  total=$(awk "BEGIN{printf \"%.4f\",$v+$n}")
  echo "$rep,$arm,$v,$n,$total,$made,$denied,$H,neighbor QPs only | denied calls | unestablished=$((20*kmax-made)) | victim D8 neighbor D12" >> "$csv"
  stop
  (cd ..; check) || exit 77
}
arms=(solo unprotected protected)
reps=1
if [[ $D == n5 ]]; then reps=5; fi
for ((rep=1;rep<=reps;rep++)); do
  for ((j=0;j<3;j++)); do arm=${arms[$(((j+rep-1)%3))]}; armrun; done
done
