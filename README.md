# MTRDMA: User-Space Control-Plane Isolation for Multi-Tenant RDMA

MTRDMA is a user-space RDMA control-plane isolator for stock Linux hosts with RDMA NICs (RNICs). It decouples **static resource occupancy** (per-type caps on QPs, MRs, and registered bytes) from **control-plane turnover** (release-side rate pacing) without modifying the kernel, vendor driver, firmware, or applications, and without intercepting the RDMA data path.

> **Double-Blind Review Artifact**: This repository contains the runtime source code (`CMakeLists.txt`, `include/`, `src/`) and the evaluation scripts (`experiments/`). Private testbed hostnames, IP addresses, and credentials have been replaced with RFC 5737 placeholders (`192.0.2.10`/`192.0.2.11`) and environment-overridable paths (`/opt/mtrdma`).

## Architecture

MTRDMA consists of two user-space components:

1. **Interposition Library (`librdma_intercept.so` + optional `libdlsym_hook.so`)**: Loaded via `LD_PRELOAD` into tenant processes. Intercepts `libibverbs` / `librdmacm` control-plane calls (and `dlsym`-resolved verbs for frameworks such as bRPC) to enforce per-type occupancy quotas (`QP`, `MR`, registered `bytes`, plus `CQ`/`PD` accounting) and release-side turnover pacing through a shared-memory ledger, while keeping `ibv_post_send`, `ibv_post_recv`, and `ibv_poll_cq` completely bypassed.
2. **Host Management Daemon (`tenant_manager_daemon`) & CLI (`tenant_manager`, `mtrdmactl`)**: Runs off the control path. Manages tenant creation/quota updates, registers process `(PID, start_time)` identities against `/proc` and Linux RDMA cgroup paths, and performs asynchronous post-exit / crash reclamation with robust mutex recovery.

## Repository Layout

```text
.
├── CMakeLists.txt           # CMake build for libraries, daemon, and CLI tools
├── include/                 # Public headers (rdma_intercept.h, dynamic_policy.h, ...)
├── src/                     # Core runtime implementation
│   ├── rdma_hooks_tenant.c  # libibverbs / librdmacm interposition & release pacing
│   ├── dlsym_hook_v4.c      # dlsym interposition for dynamically loaded verbs (e.g., bRPC)
│   ├── tenant_manager_daemon.c  # Host daemon, binding verification, crash GC & reconciliation
│   ├── rdma_reconcile.c     # Kernel RDMA cgroup / proc reconciliation helpers
│   ├── mtrdma_binding.c     # (PID, start_time) & RDMA cgroup binding verification
│   ├── shm/                 # Shared-memory tenant ledger, robust mutex & journal replay
│   └── ebpf/                # Optional eBPF / shared-memory telemetry helpers
├── scripts/
│   └── run_with_intercept.sh # LD_PRELOAD helper wrapper
└── experiments/             # Evaluation harnesses and microbenchmark workers
```

## Prerequisites

- Linux host with RDMA HCA and `rdma-core` / MLNX_OFED (`libibverbs-dev`, `librdmacm-dev`)
- CMake >= 3.10, GCC/Clang (C11), `libelf-dev`, `libbpf-dev`, `zlib1g-dev`
- Linux RDMA cgroup controller mounted (e.g., `/sys/fs/cgroup/rdma`) for kernel reconciliation and backstop tests
- `perftest` (`ib_write_bw`, `ib_read_bw`, `ib_send_bw`) and Python 3.8+ for running evaluation harnesses

## Build

```bash
mkdir -p build && cd build
cmake -DCMAKE_BUILD_TYPE=Release ..
make -j"$(nproc)"
```

This builds the following key artifacts inside `build/`:
- `librdma_intercept.so`: Core `LD_PRELOAD` control-plane interposer
- `libdlsym_hook.so`: Optional `dlsym` interposer for frameworks resolving `libibverbs` dynamically
- `tenant_manager_daemon`: Host-side tenant & lifecycle management daemon
- `tenant_manager` / `mtrdmactl`: Administrative CLI tools for creating tenants and adjusting quotas
- `mtrdma_binding_probe`: Utility for checking process-to-tenant binding state

To build with test-only lifecycle fault-injection hooks (for crash-recovery verification):
```bash
mkdir -p build-fault && cd build-fault
cmake -DCMAKE_BUILD_TYPE=Release -DMTRDMA_FAULT_INJECTION=ON ..
make -j"$(nproc)"
```

## Quick Start

1. **Start the host daemon**:
   ```bash
   sudo ./build/tenant_manager_daemon &
   ```

2. **Create a tenant with per-type occupancy limits** (e.g., tenant `10`: 32 QPs, 64 MRs, 256 MiB registered memory):
   ```bash
   ./build/tenant_manager create 10 tenant10 32 64 268435456
   ```

3. **Run an unmodified RDMA application under MTRDMA**:
   ```bash
   export RDMA_INTERCEPT_TENANT_ID=10
   # Optional: enable release-side MR turnover pacing (e.g., 1000 releases/s)
   export MTRDMA_MR_DEREG_RATE_LIMIT=1000
   ./scripts/run_with_intercept.sh ib_write_bw -d mlx5_0 ...
   ```

   For applications that load `libibverbs` via `dlopen`/`dlsym` (e.g., bRPC), set `MTRDMA_ENABLE_DLSYM_HOOK=1`.

## Experiments

See [`experiments/README.md`](experiments/README.md) for the complete mapping between paper sections, figures/tables, and the evaluation scripts in `experiments/`.
