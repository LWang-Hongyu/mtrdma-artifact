# Evaluation Scripts & Microbenchmarks

This directory contains the evaluation harnesses and microbenchmark workers used across all experiments in the paper.

> **Environment Configuration**: Before running on a two-node RDMA testbed, configure the client/server management IPs (`192.0.2.10` / `192.0.2.11`), RDMA device name (e.g., `mlx5_2`), installation path (`/opt/mtrdma`), and passwordless `sudo` (or `/opt/mtrdma/sudo.env`) in the respective harness header.

## Directory Map

| Directory | Paper Coverage | Contents |
|---|---|---|
| `mr_stock_and_turnover/` | Fig. 1(a), Fig. 5, Fig. 6, Table 4, §5.2 role comparison | Fixed-byte / 1 vs. 1,024 MR workers (`mr_active_w64.c`, `mr_active_eq.c`), batch arrival worker (`norm_batch.c`), multi-process MR worker (`multiproc_mr_diag.c`), matched-charge role vs. release-pacing harness (`run_role_vs_dereg.py`, `a_bg_worker.c`, `a_fg_worker.c`, `shm_mr_sampler_ab.c`). |
| `qp_contention_and_typed/` | Fig. 4, Table 3, Table 8 | 512-QP READ/SEND/WRITE contention suite (`run_512qp_suite.py`, `run_send_write_cap.py`, `run_reverse_solo.py`) and QP cap scripts (`run_qp_contention.sh`). |
| `tight_pool_and_ewma/` | Fig. 7, Table 5 | 1,000-MR tight-pool 8-policy matrix (`run_tight_pool_quota.sh`) and 2x2 interleaved EWMA vs. release-rate matrix (`run_ewma_samerate.py`). |
| `mixed_e2e_and_attribution/` | Fig. 8, Table 6 (factor attribution), Justitia & SR-IOV baselines | End-to-end mixed contention (`run_mixed_e2e.py`), 4-policy factor attribution (`run_mixed_attribution.py`), Justitia baseline (`justitia/`), and SR-IOV VF baseline (`sriov/sriov_harness.py`). |
| `applications_and_locality/` | Table 7 (bRPC), Fig. 9 (HERD), §6 locality dwell | bRPC overlap & `dlsym` binding harnesses (`run_brpc_overlap.sh`, `run_brpc_binding.py`), HERD 20-QP cap (`run_herd_cap.sh`, `herd_client_run.py`), and 32-QP grouped rotation dwell probe (`run_dwell_locality.py`). |
| `lifecycle_and_microbench/` | §5.5 correctness, crash recovery, binding, scaling, Fig. 10 (arbitration) | Unified regression & correctness suite (`run_unified_suite.sh`, `stage2_correctness.sh`, `stage3_scaling.sh`), crash-window fault injection (`p0a_lifecycle.sh`, `p0a_tool.c`, `robust.c`, `pending.c`), multi-tenant scaling (`exp57_scaling.sh`, `exp57_multitenant.sh`, `exp57_worker*.c`, `bench.c`, `mrlen_worker.c`), and dual-host hygiene check (`cleancheck.sh`). |
