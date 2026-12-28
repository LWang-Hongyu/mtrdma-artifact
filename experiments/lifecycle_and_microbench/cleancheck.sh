#!/bin/bash
set -eu
hostname
ps -eo stat=,comm= | awk '$1!~/^Z/ && $2~/^(ib_.*_(bw|lat)|tenant_manager_|working_set|brpc-client|attacker_churn|exp3_asym_churn|norm_reg|shm_mr_sampler)$/ {print; n++} END {print "active=" n+0;exit (n!=0)}'
find /dev/shm -maxdepth 1 \( -name 'rdma_intercept_*' -o -name 'mtrdma_*' \) | awk '{print} END{print "shm=" NR;exit (NR!=0)}'
cg=/sys/fs/cgroup/rdma/atc27_split_b/mrdereg_native_20261209
if [[ -f $cg/rdma.max ]]; then
 awk '{print;if($2!="hca_handle=max"||$3!="hca_object=max")bad=1} END{exit bad}' "$cg/rdma.max"
else echo "experiment cgroup absent";fi
