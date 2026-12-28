#!/usr/bin/env python3
"""
sriov_harness.py -- Audited SR-IOV baseline runner for Track 2 (HPDC '27 MTRDMA paper).

Revision Round 2: resolves the Round-2 safety/runtime blockers from GPT + Kimi (R2-1, R2-2,
items 1-5). See the Round-2 changelog in sriov_plan.md for the exact mapping.

Runs on .53 (testbed8) as the orchestrator, drives .51 (testbed6) over SSH, and faithfully
reproduces the ground-truth protocols:
  * E-S2 (Table 7)  <- scratch/hpdc_phase1_20261225/C.py + husky-512-20261224/formal.log:16-19
  * E-S1 (Fig. 5)   <- gate2_n5_20261221 + 5Evaluation.tex:86

Host roles (round-1 corrected): E-S2 contention + VF0/VF1 on .51, servers + physical RX on .53;
E-S1 contention + VF0/VF1 on .53, server on .51.

Safety: dual-node /tmp/mtrdma_exp.lock (explicit LOCKED ack on .51), dual-node cleancheck,
unconditional frozen-MTRDMA SHA-256 verification (observed hashes recorded), per-arm try/finally
with scoped PID/PGID teardown, VF setup inside try/finally with sriov_numvfs=0 rollback, and
manifest.json persisted in main()'s finally even on failure.

Usage:
  python3 sriov_harness.py --mode pilot          # n=1
  python3 sriov_harness.py --mode formal         # n=5
  python3 sriov_harness.py --mode rollback-only  # teardown + PF verify (locks BOTH nodes)
"""

import argparse
import base64
import csv
import datetime as _dt
import fcntl
import json
import os
import re
import shlex
import signal
import socket
import statistics
import subprocess as sp
import sys
import threading
import time
from pathlib import Path

# --------------------------------------------------------------------------- #
# Configuration (values verified read-only in Stage 0 recon, 2026-12-25)      #
# --------------------------------------------------------------------------- #
CFG = {
    "host51": "192.0.2.11",   # .51 IP (testbed6 alias only exists in the Windows ssh config)
    "ssh51": ["ssh", "-oBatchMode=yes", "-oConnectTimeout=8", "192.0.2.11"],

    # PF identity (mlx5_2 = the Track-2 RNIC on each host).
    "pf_dev53": "mlx5_2", "pf_netdev53": "ens8f1",
    "pf_dev51": "mlx5_2", "pf_netdev51": "ens3f1np1",
    "ip53_pf": "192.168.11.8", "ip51_pf": "192.168.11.6",
    "pf_gid53": 3, "pf_gid51": 3,  # routed RoCEv2 GID idx (verified)

    # VF IPs assigned to VF0/VF1 on the contention host of each arm.
    # Avoid 192.168.11.10/.11 (.10 collides with live MAC 04:3f:72:c5:56:cf on the fabric).
    "vf_ips": ["192.168.11.240", "192.168.11.241"],
    "vf_prefix": "24",
    "perftest_mode": "tcp_oob_no_R_tclass_105",
    "arp_sysctl_policy": {"arp_ignore": "1", "arp_announce": "2", "rp_filter": "0"},

    # Frozen MTRDMA build (never modified/recompiled). SHA verify is UNCONDITIONAL.
    "build53": "/opt/mtrdma/build",
    "build51": "/opt/mtrdma/deploy_final_20261220",
    "expected_sha": {
        "librdma_intercept.so": "ceda4efadfaf6a39959fb44c6be45f2cfff440810145246e07d39f00b482b56d",
        "libdlsym_hook.so": "a35cbccf4a0fb69fffdfd07d63eb01fde052f12716d519367e3181f59fb93883",
        "tenant_manager": "f02854a5c6af019d6c3e184540f7748a5eda1bfc15185c8ed159254b8d711cf0",
        "tenant_manager_daemon": "cb7720409c7f0608fa0acb99a9e3f2c808f3c1df1d1465f5a09cbe3e35a04983",
    },

    # Worker binaries (device-binding audited; churn/arrival are MR-only, no GID needed).
    "mr_churn_bin": "/opt/mtrdma/unified_repro_20261216/probeA_20261221/mr_churn",      # E-S1
    "churn_src": "/opt/mtrdma/unified_repro_20261216/q2_fix1_20261221/work/exp3_asym_churn.c",  # E-S2
    "norm_bin": "/opt/mtrdma/unified_repro_20261216/q2_fix1_20261221/work/norm_reg",    # staged on .51

    # sudo password source (same as suite.py / run_4arm_ablation.sh).
    "pw_source": "/opt/mtrdma/sudo.env",
    "pw_fallback": "/opt/mtrdma/sudo.env",

    # Perftest parameters (formal.log:16-19 / C.py / gate2_n5).
    "victim_port": 3001, "read_port_base": 4001,
    "read_procs": 16, "read_qps": 32, "read_size": 512,
    "victim_size": 65536, "victim_qps": 1,
    "churn_workers": 8,
    "es1_churn_n": 200, "es1_churn_size": 4194304, "es1_churn_dur": 14.0,   # Fig.5: 8x200x4MiB
    "es2_churn_n": 125, "es2_churn_T": 12,                                   # Table 7: 8x125x4KiB
    "arrival_n": 500, "arrival_size": 65536, "arrival_w": 1,
    "win_s": 12.0,                    # in-window [a,b] after the `go` barrier
    "solo_gate_gbps": 90.0,

    # MTRDMA quotas.
    # E-S1 (Fig.5, gate2_n5/r1_d1000_d.log:18): 100 QP / 4096 MR / 64 GiB, dereg 1000 rel/s.
    "es1_tenant": {"id": 1, "name": "churn1", "qp": 100, "mr": 4096, "mem_mb": 65536,
                   "pace_mode": "dereg", "pace_ops": 1000},
    # E-S2 (Table 7, C.py:11-14): bg 33 QP/500 MR/64 GiB @300 rel/s; arrival 2 QP/500 MR/64 GiB.
    "es2_tenant_bg": {"id": 61, "name": "husky512bg", "qp": 33, "mr": 500, "mem_mb": 65536,
                      "pace_mode": "dereg", "pace_ops": 300},
    "es2_tenant_arr": {"id": 62, "name": "husky512arr", "qp": 2, "mr": 500, "mem_mb": 65536},

    "cg_base": "/sys/fs/cgroup/rdma",

    # CPU pinning (5Evaluation.tex:86 + gate2_n5): victim core 0; churn cores 8-15 (NUMA 0).
    "pin_victim": "0", "pin_churn_base": 8,

    "out_root": "/opt/mtrdma/sriov_baseline_runs",
    "scratch_dir": "/tmp/sriov_bins",
    "remote_log_dir": "/tmp/sriov_logs",
}

LOCK_PATH = "/tmp/mtrdma_exp.lock"
RUN_ID = ""

# --------------------------------------------------------------------------- #
# Embedded per-host agent (adapted verbatim from suite.py / C.py)              #
# --------------------------------------------------------------------------- #
AGENT = r'''
import sys,os,subprocess as sp,re,json,time,threading,signal
procs={}
lines={}
def clean():
    ps=sp.check_output(['ps','-eo','stat=,comm='],text=True)
    active=[x for x in ps.splitlines() if not x.startswith('Z') and re.fullmatch(r'ib_.*_(bw|lat)|tenant_manager.*|attacker_churn|exp3_asym_churn|norm_reg|mr_churn|shm_mr_sampler|working_set|brpc-client|server|nvmf_tgt|spdk_nvme_perf|daos_server|daos_engine|daos_agent|daos_perf|hg_test_bulk',x.split()[1])]
    return [active,[x for x in os.listdir('/dev/shm') if x.startswith(('mtrdma_','rdma_intercept_'))]]
def pump(k,p):
    for x in p.stdout:
        lines[k].append((time.monotonic(),x.strip()))
def stop():
    for p in procs.values():
        if p.poll() is None: p.terminate()
    for p in procs.values():
        try:p.wait(timeout=3)
        except sp.TimeoutExpired:
            os.killpg(p.pid,signal.SIGKILL)
            p.wait()
    procs.clear()
def run(cmd,args):
    if cmd=='clean':return clean()
    if cmd=='stop':stop();return clean()
    if cmd=='start':
        for k,argv in args.items():
            lines[k]=[]
            p=procs[k]=sp.Popen(['timeout','-k','2','95','stdbuf','-oL','-eL']+argv,stdin=sp.DEVNULL,stdout=sp.PIPE,stderr=sp.STDOUT,text=True,start_new_session=True)
            threading.Thread(target=pump,args=(k,p),daemon=True).start()
    if cmd=='mark':return time.monotonic()
    if cmd=='dump':
        return {k:[x for _,x in list(lines.get(k,[]))] for k in list(lines.keys())}
    if cmd=='data':
        a,b=args
        out={}
        for k,p in procs.items():
            rows=list(lines[k])
            errs=[x for _,x in rows if re.search(r'fail|error|timed out|timeout|unable|cannot',x,re.I) and 'QP Timeout' not in x]
            vals=[float(x.split()[3]) for t,x in rows if a<t<b and re.match(r'^(512|65536)\s+\d+\s+[\d.]+\s+[\d.]+',x)]
            out[k]=[p.poll(),vals,errs[:3],rows[:14]+rows[-14:]]
        return out
'''

AGENT_HANDLER = """
try:
    for msg in sys.stdin:
        print(json.dumps(run(*json.loads(msg))))
finally:
    stop()
"""


def log(msg):
    print(f"[{_dt.datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


# --------------------------------------------------------------------------- #
# Node helpers (53 = local, 51 = remote)                                       #
# --------------------------------------------------------------------------- #
def get_pw():
    # Must `source` the PW= line (like suite.py), NOT grep|sed|tr, because the PW value may be
    # single-quoted/escaped; grep|sed|tr returns a 64-char mangled value while source gives the
    # real 16-char password.
    for src in (CFG["pw_source"], CFG["pw_fallback"]):
        try:
            out = sp.run(["bash", "-c",
                          f'source <(grep -m1 "^PW=" {src}); printf "%s" "$PW"'],
                         stdout=sp.PIPE, text=True).stdout
            if out:
                return out
        except Exception:
            continue
    raise RuntimeError("could not read sudo password from PW source files")


def sh(node, cmd, sudo=False, timeout=None, check=True):
    """Run a shell command on node '53' (local) or '51' (ssh)."""
    if node == "53":
        if sudo:
            p = sp.run(["sudo", "-S", "-p", "", "bash", "-c", cmd], input=get_pw() + "\n",
                       stdout=sp.PIPE, stderr=sp.STDOUT, text=True, timeout=timeout)
        else:
            p = sp.run(["bash", "-c", cmd], stdout=sp.PIPE, stderr=sp.STDOUT, text=True, timeout=timeout)
        out, rc = p.stdout, p.returncode
    else:
        if sudo:
            remote = "sudo -S -p '' bash -c " + shlex.quote(cmd)
            p = sp.Popen(CFG["ssh51"] + [remote], stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.STDOUT, text=True)
            out, _ = p.communicate(get_pw() + "\n", timeout=timeout)
            rc = p.returncode
        else:
            p = sp.run(CFG["ssh51"] + [cmd], stdout=sp.PIPE, stderr=sp.STDOUT, text=True, timeout=timeout)
            out, rc = p.stdout, p.returncode
    if check and rc != 0:
        raise RuntimeError(f"[{node}] cmd failed rc={rc}: {cmd}\n{out}")
    return out


# --------------------------------------------------------------------------- #
# Dual-node lock (explicit LOCKED ack on .51)                                  #
# --------------------------------------------------------------------------- #
_lock = {}


def acquire_lock(node):
    if node == "53":
        fd = open(LOCK_PATH, "a")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            fd.close()
            raise RuntimeError(f"{LOCK_PATH} held on .53 -- aborting")
        _lock[node] = fd
        log(f"acquired {LOCK_PATH} on .53")
        return
    # .51: explicit acknowledgement. Record the remote PID for a clean kill on release
    # (the ssh connection close alone does NOT reliably terminate `flock …; sleep 86400`).
    cmd = (f"echo $$ > /tmp/sriov_lock51.pid; exec 9>{LOCK_PATH}; "
           f"flock -n 9 || exit 77; echo LOCKED; sleep 86400")
    p = sp.Popen(CFG["ssh51"] + [cmd], stdout=sp.PIPE, stderr=sp.STDOUT, text=True)
    got = []

    def _read():
        got.append(p.stdout.readline())

    t = threading.Thread(target=_read, daemon=True)
    t.start()
    t.join(timeout=8)
    if not got or got[0].strip() != "LOCKED":
        # clean up any remote holder that may have just grabbed the lock
        try:
            sh("51", "if test -f /tmp/sriov_lock51.pid; then p=$(cat /tmp/sriov_lock51.pid); "
                     "kill -9 -$p 2>/dev/null; kill -9 $p 2>/dev/null; rm -f /tmp/sriov_lock51.pid; fi",
               check=False)
        except Exception:
            pass
        p.terminate()
        try:
            p.wait(timeout=3)
        except sp.TimeoutExpired:
            p.kill()
        raise RuntimeError("/tmp/mtrdma_exp.lock held on .51 -- aborting (no LOCKED ack)")
    _lock[node] = p
    log("acquired /tmp/mtrdma_exp.lock on .51 (LOCKED ack received)")


def release_lock(node):
    if node not in _lock:
        return
    if node == "53":
        fcntl.flock(_lock[node], fcntl.LOCK_UN)
        _lock[node].close()
    else:
        # explicitly kill the remote lock-holder process group, then close the local ssh wrapper
        sh("51", "if test -f /tmp/sriov_lock51.pid; then p=$(cat /tmp/sriov_lock51.pid); "
                 "kill -9 -$p 2>/dev/null; kill -9 $p 2>/dev/null; rm -f /tmp/sriov_lock51.pid; fi",
           check=False)
        _lock[node].terminate()
        try:
            _lock[node].wait(timeout=3)
        except sp.TimeoutExpired:
            _lock[node].kill()
            _lock[node].wait()
    del _lock[node]
    log(f"released {LOCK_PATH} on .{node}")


# --------------------------------------------------------------------------- #
# Dual-node cleancheck / unconditional SHA verification                        #
# --------------------------------------------------------------------------- #
CLEAN_PAT = (r"ib_.*_(bw|lat)|tenant_manager.*|attacker_churn|exp3_asym_churn|norm_reg|"
             r"mr_churn|shm_mr_sampler|working_set|brpc-client|server|nvmf_tgt|spdk_nvme_perf|"
             r"daos_server|daos_engine|daos_agent|daos_perf|hg_test_bulk")


def cleancheck():
    # grep -Ex = exact comm match (mirrors the agent's re.fullmatch), so system daemons
    # named *-server (ovsdb-server, f2b/server, sftp-server) are NOT false positives.
    script = ("ps -eo stat=,comm= | awk '$1!~/^Z/ {print $2}' | "
              f"grep -Ex '{CLEAN_PAT}' ; "
              "ls /dev/shm 2>/dev/null | grep -E '^(mtrdma_|rdma_intercept_)' ; true")
    dirty = []
    for node in ("53", "51"):
        out = sh(node, script, check=False).strip()
        if out:
            dirty.append(f".{node}: {out!r}")
    if dirty:
        raise RuntimeError("cleancheck failed: " + " | ".join(dirty))
    log("cleancheck OK (both nodes clean)")


def observed_shas():
    files = list(CFG["expected_sha"].keys())
    join = " ".join(files)
    result = {f: {} for f in files}
    for node, build in (("53", CFG["build53"]), ("51", CFG["build51"])):
        out = sh(node, f"cd {build} && sha256sum {join}")
        for line in out.splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[1] in result:
                result[parts[1]][node] = parts[0]
    return result


def verify_frozen_sha():
    """Unconditional SHA verification on BOTH hosts (no bypass flag)."""
    obs = observed_shas()
    for f, nodes in obs.items():
        for node in ("53", "51"):
            if nodes.get(node) != CFG["expected_sha"][f]:
                raise RuntimeError(f".{node} SHA mismatch for {f}: {nodes.get(node)}")
    log("frozen MTRDMA SHA-256 verified on .53 and .51")
    return obs


# --------------------------------------------------------------------------- #
# VF discovery (virtfn symlinks), configure + GID proof, teardown              #
# --------------------------------------------------------------------------- #
def readlink_f(node, path):
    return sh(node, f"readlink -f {path} 2>/dev/null", check=False).strip()


def cat_f(node, path):
    return sh(node, f"cat {path} 2>/dev/null", check=False).strip()


def discover_vfs(node, pf_netdev, num_vfs):
    """Discover VFs strictly via /sys/.../device/virtfnN symlinks."""
    pf = f"/sys/class/net/{pf_netdev}/device"
    pf_bdf = os.path.basename(readlink_f(node, pf))
    vfs = []
    for idx in range(num_vfs):
        virt = f"{pf}/virtfn{idx}"
        bdf = os.path.basename(readlink_f(node, virt))
        if not bdf or bdf.startswith("virtfn"):
            continue
        physfn = os.path.basename(readlink_f(node, f"{virt}/physfn"))
        ibdev = sh(node, f"ls {virt}/infiniband 2>/dev/null | head -1", check=False).strip()
        netdev = sh(node, f"ls {virt}/net 2>/dev/null | head -1", check=False).strip()
        mac = cat_f(node, f"{virt}/net/{netdev}/address") if netdev else ""
        ip = sh(node, f"ip -4 -o addr show {netdev} 2>/dev/null | awk '{{print $4}}' | head -1",
                check=False).strip() if netdev else ""
        vfs.append({"idx": idx, "bdf": bdf, "physfn": physfn, "pf_bdf": pf_bdf, "ibdev": ibdev,
                    "netdev": netdev, "mac": mac, "ip": ip})
    return vfs


def ip_to_gid(ip):
    a, b, c, d = [int(x) for x in ip.split(".")]
    hi = (a << 8) | b
    lo = (c << 8) | d
    return f"0000:0000:0000:0000:0000:ffff:{hi:04x}:{lo:04x}"


def vf_gid_index(node, ibdev, ip):
    """Return (gid_idx, gid) of the RoCEv2 GID equal to ip_to_gid(ip)."""
    expect = ip_to_gid(ip)
    zero = "0000:0000:0000:0000:0000:0000:0000:0000"
    for i in range(0, 32):
        t = cat_f(node, f"/sys/class/infiniband/{ibdev}/ports/1/gid_attrs/types/{i}")
        g = cat_f(node, f"/sys/class/infiniband/{ibdev}/ports/1/gids/{i}")
        if "RoCE v2" in t and g and g != zero and g == expect:
            return i, g
    return None, None


def vf_create(node, pf_netdev, num_vfs):
    sh(node, f"echo {num_vfs} > /sys/class/net/{pf_netdev}/device/sriov_numvfs", sudo=True)
    deadline = time.time() + 20
    while time.time() < deadline:
        vfs = discover_vfs(node, pf_netdev, num_vfs)
        if len(vfs) >= num_vfs:
            log(f"[.{node}] VFs created: {[(v['bdf'], v['ibdev']) for v in vfs]}")
            return vfs
        time.sleep(0.5)
    raise RuntimeError(f"[.{node}] VFs did not appear after sriov_numvfs write")


_saved_sysctls = {}


def _save_pf_sysctls(node, pf_netdev):
    keys = [f"net.ipv4.conf.{pf_netdev}.{k}" for k in CFG["arp_sysctl_policy"]]
    saved = {}
    for k in keys:
        saved[k] = sh(node, f"sysctl -n {k}").strip()
    _saved_sysctls[node] = saved
    log(f"[.{node}] saved PF sysctls: {saved}")


def _apply_sysctls(node, d):
    if not d:
        return
    cmd = " && ".join(f"sysctl -w {k}={v}" for k, v in d.items())
    sh(node, cmd, sudo=True)


def _flush_vf_neigh(node):
    for ip in CFG["vf_ips"]:
        sh(node, f"ip neigh flush {ip} 2>/dev/null || true", sudo=True, check=False)


def _expected_gid_suffixes(ip):
    """Return both decimal-dotted (perftest stdout) and hex (sysfs) IPv4-mapped GID suffixes."""
    a, b, c, d = [int(x) for x in ip.split(".")]
    dec = f"255:255:{a}:{b}:{c}:{d}"
    hx = f"ffff:{(a << 8) | b:04x}:{(c << 8) | d:04x}"
    return (dec, hx)


def _forbidden_pf_suffixes(node):
    pf_ip = CFG["ip53_pf"] if node == "53" else CFG["ip51_pf"]
    return _expected_gid_suffixes(pf_ip)


def verify_perftest_vf_proof(txt, expected_ibdev, expected_ip, node, label, require_gid=True):
    """HARD assertion: verify perftest stdout used the exact VF IB device and VF local GID."""
    devs = re.findall(r"Device\s*:\s*(mlx5_\d+)", txt)
    for d in devs:
        if d != expected_ibdev or d == "mlx5_2":
            raise RuntimeError(
                f"VF PROOF FAILED [{label}]: Device={d} (expected {expected_ibdev}, never mlx5_2)"
            )
    if require_gid and not devs:
        raise RuntimeError(f"VF PROOF FAILED [{label}]: no Device: line found in perftest stdout")

    gids = re.findall(r"local address:[^\n]*\n\s*GID:\s*([0-9a-fA-F:]+)", txt)
    if require_gid and not gids:
        raise RuntimeError(f"VF PROOF FAILED [{label}]: no local address GID found in perftest stdout")
    exp_sufs = _expected_gid_suffixes(expected_ip)
    bad_sufs = _forbidden_pf_suffixes(node)
    for g in gids:
        gl = g.lower()
        if any(gl.endswith(bs) for bs in bad_sufs):
            raise RuntimeError(f"VF PROOF FAILED [{label}]: PF-fallback GID detected: {g}")
        if not any(gl.endswith(es) for es in exp_sufs):
            raise RuntimeError(
                f"VF PROOF FAILED [{label}]: GID={g} does not match expected VF IP {expected_ip} ({exp_sufs})"
            )
    return {"devices": sorted(set(devs)), "gids": sorted(set(gids))}


def read_vf_hw_counters(node, ibdev, netdev=None):
    """Read IB port counters (4-byte lanes) and optional vport RDMA byte counters."""
    t = time.monotonic()
    out = sh(node, f"cat /sys/class/infiniband/{ibdev}/ports/1/counters/port_xmit_data "
                   f"/sys/class/infiniband/{ibdev}/ports/1/counters/port_rcv_data")
    parts = out.split()
    xmit, rcv = int(parts[0]), int(parts[1])
    res = {"t": t, "port_xmit_data": xmit, "port_rcv_data": rcv}
    if netdev:
        et = sh(node, f"ethtool -S {netdev} 2>/dev/null | grep -E 'vport_rdma_unicast_bytes' || true", check=False)
        for line in et.splitlines():
            m = re.search(r"(tx_vport_rdma_unicast_bytes|rx_vport_rdma_unicast_bytes):\s*(\d+)", line)
            if m:
                res[m.group(1)] = int(m.group(2))
    return res


def vf_hw_delta_fields(prefix, c0, c1):
    dx = c1["port_xmit_data"] - c0["port_xmit_data"]
    dr = c1["port_rcv_data"] - c0["port_rcv_data"]
    out = {
        f"{prefix}_xmit_data_delta": dx,
        f"{prefix}_rcv_data_delta": dr,
        f"{prefix}_xmit_bytes_delta": dx * 4,
        f"{prefix}_rcv_bytes_delta": dr * 4,
    }
    for k, short in (("tx_vport_rdma_unicast_bytes", "tx_vport_rdma_bytes_delta"),
                     ("rx_vport_rdma_unicast_bytes", "rx_vport_rdma_bytes_delta")):
        if k in c0 and k in c1:
            out[f"{prefix}_{short}"] = c1[k] - c0[k]
    return out


def vf_configure(node, pf_netdev, vfs):
    peer = "51" if node == "53" else "53"
    _save_pf_sysctls(node, pf_netdev)
    _flush_vf_neigh(node)
    _flush_vf_neigh(peer)
    sysctl_updates = {f"net.ipv4.conf.{pf_netdev}.{k}": v for k, v in CFG["arp_sysctl_policy"].items()}
    for vf, ip in zip(vfs, CFG["vf_ips"]):
        net = vf["netdev"]
        # strict VF verification (audit item 5): physfn, MAC, netdev, ibdev must be present.
        if not (vf["ibdev"] and vf["netdev"] and vf["mac"]):
            raise RuntimeError(f"[.{node}] incomplete VF{vf['idx']} discovery: {vf}")
        if vf["physfn"] != vf["pf_bdf"]:
            raise RuntimeError(f"[.{node}] VF{vf['idx']} physfn={vf['physfn']} != PF {vf['pf_bdf']}")
        sh(node, f"ip link set {net} up && ip addr flush dev {net} && "
                 f"ip addr add {ip}/{CFG['vf_prefix']} dev {net}", sudo=True)
        for k, v in CFG["arp_sysctl_policy"].items():
            sysctl_updates[f"net.ipv4.conf.{net}.{k}"] = v
        time.sleep(1)
        got_ip = sh(node, f"ip -4 -o addr show {net} | awk '{{print $4}}' | head -1",
                    check=False).strip().split("/")[0]
        if got_ip != ip:
            raise RuntimeError(f"[.{node}] VF{vf['idx']} ip={got_ip} != assigned {ip}")
        gid_idx, gid = vf_gid_index(node, vf["ibdev"], ip)
        if gid_idx is None:
            raise RuntimeError(f"[.{node}] no RoCEv2 GID matching {ip} on {vf['ibdev']} "
                               f"(traffic would silently fall back to PF!)")
        vf["gid_idx"], vf["gid"], vf["ip"] = gid_idx, gid, ip
        log(f"[.{node}] VF{vf['idx']} {vf['ibdev']} ({vf['bdf']}, physfn={vf['physfn']}) "
            f"net={net} ip={ip} mac={vf['mac']} gid_idx={gid_idx} gid={gid}")
    _apply_sysctls(node, sysctl_updates)
    _flush_vf_neigh(peer)
    log(f"[.{node}] applied ARP/rp_filter isolation sysctls on PF + VFs and flushed peer ARP for {CFG['vf_ips']}")
    return vfs


def pf_snapshot(node):
    """Read LIVE PF facts from a node (never hardcode the IP)."""
    net = CFG["pf_netdev53"] if node == "53" else CFG["pf_netdev51"]
    dev = CFG["pf_dev53"] if node == "53" else CFG["pf_dev51"]
    d = f"/sys/class/net/{net}/device"
    bdf = os.path.basename(readlink_f(node, d))
    ip = sh(node, f"ip -4 -o addr show {net} | awk '{{print $4}}' | head -1", check=False).strip()
    gid_idx = None
    for i in range(0, 32):
        t = cat_f(node, f"/sys/class/infiniband/{dev}/ports/1/gid_attrs/types/{i}")
        g = cat_f(node, f"/sys/class/infiniband/{dev}/ports/1/gids/{i}")
        if "RoCE v2" in t and g and not g.startswith("fe80") and \
                g != "0000:0000:0000:0000:0000:0000:0000:0000":
            gid_idx = i
            break
    eswitch = sh(node, f"devlink dev eswitch show pci/{bdf} 2>&1", check=False).strip()
    return {"node": node, "netdev": net, "ibdev": dev, "bdf": bdf,
            "numa": cat_f(node, f"{d}/numa_node"),
            "totalvfs": cat_f(node, f"{d}/sriov_totalvfs"),
            "numvfs": cat_f(node, f"{d}/sriov_numvfs"),
            "ip": ip, "link": cat_f(node, f"/sys/class/net/{net}/operstate"),
            "gid_idx": gid_idx, "eswitch": eswitch or "legacy(unreadable)"}


def vf_teardown(node, pf_netdev):
    peer = "51" if node == "53" else "53"
    try:
        sh(node, f"echo 0 > /sys/class/net/{pf_netdev}/device/sriov_numvfs", sudo=True)
        time.sleep(2)
    finally:
        if node in _saved_sysctls:
            _apply_sysctls(node, _saved_sysctls[node])
            log(f"[.{node}] restored PF sysctls: {_saved_sysctls[node]}")
            del _saved_sysctls[node]
        _flush_vf_neigh(node)
        _flush_vf_neigh(peer)
    snap = pf_snapshot(node)
    if snap["numvfs"] != "0":
        raise RuntimeError(f"[.{node}] rollback failed: sriov_numvfs={snap['numvfs']} (expected 0)")
    log(f"[.{node}] VFs torn down (sriov_numvfs=0)")
    return snap


def compare_pf(pre, post):
    """Assert post-rollback PF state matches pre-flight (audit item 5)."""
    problems = []
    if post.get("ip") != pre.get("ip"):
        problems.append(f"ip {pre.get('ip')} -> {post.get('ip')}")
    if (post.get("link") or "").lower() != "up":
        problems.append(f"link={post.get('link')}")
    if post.get("gid_idx") != pre.get("gid_idx"):
        problems.append(f"gid_idx {pre.get('gid_idx')} -> {post.get('gid_idx')}")
    if post.get("numvfs") != "0":
        problems.append(f"numvfs={post.get('numvfs')}")
    if problems:
        raise RuntimeError(f"PF .{post.get('node')} post-rollback mismatch: " + "; ".join(problems))
    log(f"PF .{post.get('node')} post-rollback matches pre-flight")


# --------------------------------------------------------------------------- #
# Staged binaries (C.py:79-96): norm_reg + barrier-synced exp3_asym_churn      #
# --------------------------------------------------------------------------- #
def stage_norm_reg(node):
    """Copy norm_reg into the node's scratch dir, verify exec bit, return its SHA-256.

    Binary-safe (reads bytes from .53 and pushes over ssh stdin, matching C.py:82-83).
    """
    dst = f"{CFG['scratch_dir']}/norm_reg"
    if node == "53":
        sh(node, f"mkdir -p {CFG['scratch_dir']} && cp {CFG['norm_bin']} {dst} && chmod 700 {dst}")
    else:
        raw = Path(CFG["norm_bin"]).read_bytes()
        p = sp.Popen(CFG["ssh51"] + [f"mkdir -p {CFG['scratch_dir']} && cat > {dst} && chmod 700 {dst}"],
                     stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.STDOUT)
        out, _ = p.communicate(raw, timeout=60)
        if p.returncode != 0:
            raise RuntimeError(f"staging norm_reg on .51 failed:\n{out}")
    sh(node, f"test -x {dst}")
    sha = sh(node, f"sha256sum {dst}").split()[0]
    log(f"[.{node}] staged {dst} (sha256={sha})")
    return sha


def build_sync_churn(node, source_path, root):
    """Inject the ready.*/go barrier into exp3_asym_churn.c and compile it on `node`."""
    src = sh("53", f"cat {source_path}")
    assert src.count("double t0 = now_s();") == 1, "barrier anchor not unique in exp3_asym_churn.c"
    barrier = (
        'char ready[512];\n'
        f'snprintf(ready,sizeof(ready),"%s/ready.%d","{root}",getpid());\n'
        'FILE *flag=fopen(ready,"w");\n'
        'if(!flag) return 90;\n'
        'fclose(flag);\n'
        f'for(int i=0;access("{root}/go",F_OK);i++){{if(i>10000)return 91;usleep(1000);}}\n'
    )
    src = src.replace("double t0 = now_s();", barrier + "double t0 = now_s();")
    sh(node, f"mkdir -p {root} && rm -f {root}/ready.* {root}/go")
    if node == "51":
        p = sp.Popen(CFG["ssh51"] + [f"cd {root} && cat > sync.c && "
                                     f"gcc -O2 sync.c -o exp3_asym_churn -libverbs && "
                                     f"sha256sum sync.c exp3_asym_churn"],
                     stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.STDOUT, text=True)
        out, _ = p.communicate(src, timeout=120)
        if p.returncode != 0:
            raise RuntimeError(f"sync churn build failed on .51:\n{out}")
    else:
        Path(f"{root}/sync.c").write_text(src)
        sh(node, f"cd {root} && gcc -O2 sync.c -o exp3_asym_churn -libverbs")
    log(f"[.{node}] barrier-synced exp3_asym_churn built at {root}/exp3_asym_churn")
    return f"{root}/exp3_asym_churn"


# --------------------------------------------------------------------------- #
# MTRDMA control-plane helpers (on the contention node)                         #
# --------------------------------------------------------------------------- #
def mtrdma_env(tenant, node, pace_mode="none", pace_ops=0):
    build = CFG["build53"] if node == "53" else CFG["build51"]
    cfg = f"{CFG['scratch_dir']}/binding.conf"
    e = (f"MTRDMA_BINDING_CONFIG={cfg} LD_PRELOAD={build}/librdma_intercept.so "
         f"RDMA_INTERCEPT_LOG_FILE_PATH=/dev/stderr RDMA_INTERCEPT_ENABLE=1 "
         f"RDMA_INTERCEPT_FASTPATH=1 RDMA_INTERCEPT_ENABLE_MR_CONTROL=1 "
         f"RDMA_INTERCEPT_ENABLE_QP_CONTROL=1 RDMA_TENANT_ID={tenant} "
         f"RDMA_INTERCEPT_PACE_MODE={pace_mode}")
    if pace_ops:
        e += f" RDMA_INTERCEPT_PACE_OPS={pace_ops}"
    return e


def cgroup_path(name):
    return f"{CFG['cg_base']}/{name}"


_daemon_procs = []


def start_daemon(node, build, cfg):
    """Start tenant_manager_daemon fully detached and return once it is alive.

    We deliberately avoid `sp.run`/`communicate` on a backgrounded `nohup … &` (the `sudo
    bash -c` never exits and holds the stdout pipe, hanging communicate()). Instead we Popen
    with stdout/stderr redirected to a log file (no pipes) and poll `pgrep` for readiness.
    """
    daemon_cmd = f"cd {build} && exec env MTRDMA_BINDING_CONFIG={cfg} ./tenant_manager_daemon"
    if node == "53":
        logf = open("/tmp/sriov_daemon.log", "w")
        p = sp.Popen(["sudo", "-S", "-p", "", "bash", "-c", daemon_cmd],
                     stdin=sp.PIPE, stdout=logf, stderr=sp.STDOUT, start_new_session=True)
        p.stdin.write((get_pw() + "\n").encode())
        p.stdin.close()
        _daemon_procs.append(p)
    else:
        remote = ("sudo -S -p '' bash -c " +
                  shlex.quote(f"{daemon_cmd} >/tmp/sriov_daemon.log 2>&1"))
        p = sp.Popen(CFG["ssh51"] + [remote], stdin=sp.PIPE,
                     stdout=sp.DEVNULL, stderr=sp.DEVNULL)
        p.stdin.write((get_pw() + "\n").encode())
        p.stdin.close()
        _daemon_procs.append(p)
    for _ in range(30):
        pid = sh(node, "pgrep -f 'tenant_manager_daemo[n]' | head -1", check=False).strip()
        if pid:
            sh(node, f"echo {pid} > /tmp/sriov_daemon.pid")
            log(f"[.{node}] tenant_manager_daemon ready (pid={pid})")
            return pid
        time.sleep(0.5)
    raise RuntimeError(f"[.{node}] tenant_manager_daemon did not become ready")


def mtrdma_setup(node, tenants):
    build = CFG["build53"] if node == "53" else CFG["build51"]
    cfg = f"{CFG['scratch_dir']}/binding.conf"
    sh(node, f"mkdir -p {CFG['scratch_dir']}", sudo=True)
    bind_lines = []
    for t in tenants:
        cg = cgroup_path(t["name"])
        sh(node, f"mkdir -p {cg} && chown why {cg}/cgroup.procs", sudo=True)
        bind_lines.append(f"/{t['name']} {t['id']}")
    sh(node, "printf '%s\\n' " + " ".join(shlex.quote(l) for l in bind_lines) + f" > {cfg}", sudo=True)
    start_daemon(node, build, cfg)
    for t in tenants:
        sh(node, f"cd {build} && ./tenant_manager --create {t['id']} --name {t['name']} "
                 f"--quota {t['qp']},{t['mr']},{t['mem_mb']}", sudo=True)
    # pace shm hygiene (C.py:25)
    for t in tenants:
        if t.get("pace_mode", "none") != "none":
            sh(node, f"truncate -s 64 /dev/shm/mtrdma_pace_{t['id']} && "
                     f"chmod 666 /dev/shm/mtrdma_pace_{t['id']}", sudo=True)


def mtrdma_teardown(node, tenants):
    names = " ".join(cgroup_path(t["name"]) for t in tenants)
    shm_files = ["rdma_intercept_binding_shm_v1", "rdma_intercept_shm_v4",
                 "rdma_intercept_tenant_shm_v5", "mtrdma_tenant_policy_v1"]
    shm_files += [f"mtrdma_pace_{t['id']}" for t in tenants if t.get("pace_mode", "none") != "none"]
    shm_paths = " ".join(f"/dev/shm/{f}" for f in shm_files)
    sh(node, "if test -f /tmp/sriov_daemon.pid; then kill $(cat /tmp/sriov_daemon.pid) 2>/dev/null; sleep 1; fi; "
             f"rm -f /tmp/sriov_daemon.pid /tmp/sriov_daemon.log {shm_paths}; "
             f"rmdir {names} 2>/dev/null; true", sudo=True)


def tenant_status(node, tid):
    build = CFG["build53"] if node == "53" else CFG["build51"]
    return sh(node, f"cd {build} && ./tenant_manager --status {tid}", sudo=True)


# --------------------------------------------------------------------------- #
# Measurement: ethtool counters + agent wrapper                                #
# --------------------------------------------------------------------------- #
def wire(node, netdev):
    t = time.monotonic()
    out = sh(node, f"ethtool -S {netdev}", check=False)
    if "rx_bytes_phy" not in out or "tx_bytes_phy" not in out:
        raise RuntimeError(f"ethtool -S {netdev} missing phy counters on .{node}")

    def grab(k):
        m = re.search(rf"\b{k}:\s*(\d+)", out)
        return int(m.group(1)) if m else 0
    return [t, grab("rx_bytes_phy"), grab("rx_prio0_bytes"), grab("tx_bytes_phy")]


class Agent:
    def __init__(self, node):
        self.node = node
        self.remote = None
        if node == "53":
            ns = {"__name__": "agent53"}
            exec(compile(AGENT, "agent53", "exec"), ns)
            self._run = ns["run"]
        else:
            code = base64.b64encode((AGENT + AGENT_HANDLER).encode()).decode()
            self.remote = sp.Popen(
                CFG["ssh51"] + [f"python3 -u -c 'import base64;exec(base64.b64decode(\"{code}\"))'"],
                stdin=sp.PIPE, stdout=sp.PIPE, text=True)

    def call(self, cmd, args=None):
        if self.node == "53":
            return self._run(cmd, args)
        print(json.dumps([cmd, args]), file=self.remote.stdin, flush=True)
        return json.loads(self.remote.stdout.readline())

    def close(self):
        if self.remote is not None:
            self.remote.stdin.close()
            self.remote.wait(timeout=6)


# --------------------------------------------------------------------------- #
# Command builders (flags from formal.log:16-19 / C.py / gate2_n5)             #
# --------------------------------------------------------------------------- #
def wire_row_fields(w, z):
    dt = z[0] - w[0]
    return {
        "rx_phy_gbps": round((z[1] - w[1]) * 8e-9 / dt, 3),
        "rx_prio0_gbps": round((z[2] - w[2]) * 8e-9 / dt, 3),
        "tx_phy_gbps": round((z[3] - w[3]) * 8e-9 / dt, 3),
        "wire_dt_s": round(dt, 4),
        "t_w": round(w[0], 6),
        "t_z": round(z[0], 6),
        "rx_bytes_phy_start": w[1],
        "rx_bytes_phy_end": z[1],
        "rx_prio0_bytes_start": w[2],
        "rx_prio0_bytes_end": z[2],
        "tx_bytes_phy_start": w[3],
        "tx_bytes_phy_end": z[3],
    }


def dump_worker_logs(agent, rundir, tag, extra=None):
    wdir = Path(rundir) / "worker_logs"
    wdir.mkdir(parents=True, exist_ok=True)
    dumped = agent.call("dump")
    for k, lines_k in dumped.items():
        (wdir / f"{tag}_{k}.log").write_text("\n".join(lines_k) + ("\n" if lines_k else ""))
    if extra:
        for k, txt in extra.items():
            (wdir / f"{tag}_{k}.log").write_text(txt)
    return dumped


def s0_server_cmd(dev, gid, port):
    # No -R (avoids Linux rdma_cm PF-fallback bug); TCP OOB QP exchange with --tclass 105.
    return shlex.split(f"ib_write_bw -d {dev} -x {gid} -s {CFG['victim_size']} "
                       f"-q {CFG['victim_qps']} -p {port} -F --tclass 105 --run_infinitely --report_gbits")


def s0_client_cmd(vf, gid, port, peer_ip):
    # No -R (binds true VF device & VF GID); continuous streaming (no -D 1).
    return shlex.split(f"ib_write_bw -d {vf} -x {gid} -s {CFG['victim_size']} "
                       f"-l 128 -n 128 -q {CFG['victim_qps']} -p {port} --run_infinitely "
                       f"--report_gbits -F --tclass 105 {peer_ip}")


def victim_server_cmd(dev, gid, port):
    return shlex.split(f"ib_write_bw -d {dev} -x {gid} -s {CFG['victim_size']} "
                       f"-q {CFG['victim_qps']} -p {port} --run_infinitely --report_gbits -F --tclass 105")


def victim_client_cmd(vf, gid, port, server_ip):
    return shlex.split(f"ib_write_bw -d {vf} -x {gid} -s {CFG['victim_size']} -l 128 -n 128 "
                       f"-q {CFG['victim_qps']} -p {port} --run_infinitely --report_gbits -F --tclass 105 {server_ip}")


def read_server_cmd(dev, gid, port):
    return shlex.split(f"ib_read_bw -d {dev} -x {gid} -s {CFG['read_size']} -q {CFG['read_qps']} "
                       f"-p {port} --run_infinitely --report_gbits -F --tclass 105")


def read_client_cmd(vf, gid, port, server_ip):
    return shlex.split(f"ib_read_bw -d {vf} -x {gid} -s {CFG['read_size']} -l 1 -n 5 "
                       f"-q {CFG['read_qps']} -p {port} --run_infinitely --report_gbits -F --tclass 105 {server_ip}")


def wrap(argv, node, tenant, cg_name, pace_mode="none", pace_ops=0):
    """C.py wrap(): echo $$ into cgroup, then exec under MTRDMA env."""
    prefix = (f"echo $$ > {cgroup_path(cg_name)}/cgroup.procs || exit 73; "
              f"exec env {mtrdma_env(tenant, node, pace_mode, pace_ops)} \"$@\"")
    return ["bash", "-ec", prefix, "job"] + argv


# --------------------------------------------------------------------------- #
# Server launchers (remote log dir on the server host)                         #
# --------------------------------------------------------------------------- #
def start_server_loop(node, argv, tag, logdir):
    """Start a persistent server loop on `node`; logs go to `logdir` ON `node`."""
    logp = f"{logdir}/{tag}_srv.log"
    cmd = shlex.join(argv)
    # setsid: the loop becomes its own process-group leader (pid == pgid), scoped-killable.
    # N3: stdbuf -oL on server loops so server logs flush line-by-line.
    loop = (f"mkdir -p {logdir}; setsid bash -c 'while true; do stdbuf -oL -eL {cmd}; sleep 0.2; done' "
            f"</dev/null > {logp} 2>&1 & echo $!")
    pid = sh(node, loop).strip()
    return pid


def server_ready(node, port, pid, timeout=15):
    """Wait until OUR spawned perftest server process (pgid == pid) is alive and waiting.

    rdma_cm (`-R`) does NOT create a TCP listener visible in `ss -tln`, so we probe for the
    ib_*_bw process in our own process group instead of a TCP port (audit item 5).
    """
    deadline = time.time() + timeout
    probe = (f"ps -eo pgid=,comm= | awk '$1=={pid} && $2 ~ /^ib_(write|read|send|atomic)_bw$/ "
             f"{{print 1}}'")
    while time.time() < deadline:
        if sh(node, probe, check=False).strip():
            return
        time.sleep(0.25)
    raise RuntimeError(f"server on .{node}:{port} not ready (no ib_*_bw in pgid {pid})")


def kill_server(node, pid):
    """Terminate the whole server process group (scoped; no broad pkill)."""
    sh(node, f"kill -TERM -{pid} 2>/dev/null; sleep 0.3; kill -KILL -{pid} 2>/dev/null; true", check=False)


# --------------------------------------------------------------------------- #
# S0 sanity gate                                                               #
# --------------------------------------------------------------------------- #
def s0_solo(agent, vf, peer_node, peer_ip, peer_dev, peer_gid, tag, logdir, rundir, pin=None):
    cnode = agent.node
    pf_ib = CFG["pf_dev53"] if cnode == "53" else CFG["pf_dev51"]
    port = CFG["victim_port"]
    log(f"S0 {tag}: starting server on .{peer_node}:{port}")
    srv_pid = start_server_loop(peer_node, s0_server_cmd(peer_dev, peer_gid, port), tag, logdir)
    log(f"S0 {tag}: server pid={srv_pid}; waiting ready")
    try:
        server_ready(peer_node, port, srv_pid)
        log(f"S0 {tag}: server ready; starting victim client on .{cnode} {vf['ibdev']} ({vf['ip']})")
        client = s0_client_cmd(vf["ibdev"], vf["gid_idx"], port, peer_ip)
        if pin:
            client = ["taskset", "-c", pin] + client
        agent.call("start", {"victim": client})
        log(f"S0 {tag}: client started; warmup 6s")
        time.sleep(6)                   # connection/ARP warmup past first 5s report (excluded from window)
        a = agent.call("mark")
        w = wire("53", CFG["pf_netdev53"])   # physical RX/TX always on .53 receiver NIC
        vf_c0 = read_vf_hw_counters(cnode, vf["ibdev"], vf["netdev"])
        pf_c0 = read_vf_hw_counters(cnode, pf_ib)
        time.sleep(CFG["win_s"])
        z = wire("53", CFG["pf_netdev53"])
        vf_c1 = read_vf_hw_counters(cnode, vf["ibdev"], vf["netdev"])
        pf_c1 = read_vf_hw_counters(cnode, pf_ib)
        b = agent.call("mark")
        log(f"S0 {tag}: window done; collecting data")
        data = agent.call("data", [a, b])
        dumped = dump_worker_logs(agent, rundir, tag)
        log(f"S0 {tag}: data collected; {len(data.get('victim',[None,[]])[1])} victim samples")
    finally:
        agent.call("stop")
        kill_server(peer_node, srv_pid)
    vals = data["victim"][1]
    if not vals:
        raise RuntimeError(f"S0 {tag}: no in-window victim samples")
    vtxt = "\n".join(dumped.get("victim", []))
    proof = verify_perftest_vf_proof(vtxt, vf["ibdev"], vf["ip"], cnode, f"S0 {tag} victim")
    vf_d = vf_hw_delta_fields(f"vf{vf['idx']}", vf_c0, vf_c1)
    pf_d = vf_hw_delta_fields(f"pf{cnode}_cli", pf_c0, pf_c1)
    if vf_d[f"vf{vf['idx']}_xmit_data_delta"] <= 0 or vf_d[f"vf{vf['idx']}_rcv_data_delta"] <= 0:
        raise RuntimeError(f"S0 {tag}: VF{vf['idx']} HW counters did not advance: {vf_d}")
    if pf_d[f"pf{cnode}_cli_xmit_bytes_delta"] > 10_000_000:
        raise RuntimeError(f"S0 {tag}: unexpected PF client TX during VF solo: {pf_d}")
    gbps = statistics.mean(vals)
    row = {"victim_gbps": round(gbps, 3),
           "victim_samples": len(vals),
           **wire_row_fields(w, z),
           **vf_d,
           **pf_d,
           f"verified_vf{vf['idx']}_gid": ",".join(proof["gids"]),
           f"verified_vf{vf['idx']}_dev": ",".join(proof["devices"]),
           "gate_ok": gbps >= CFG["solo_gate_gbps"]}
    if not row["gate_ok"]:
        raise RuntimeError(f"S0 {tag}: line-rate gate FAILED {gbps:.2f} < {CFG['solo_gate_gbps']}")
    return row


# --------------------------------------------------------------------------- #
# E-S1 (Fig. 5): contention on .53                                              #
# --------------------------------------------------------------------------- #
def run_es1(agent, n, rundir, obs):
    node, peer = "53", "51"
    pf_net = CFG["pf_netdev53"]
    logdir = f"{CFG['remote_log_dir']}/{RUN_ID}"
    rows = []
    es1_arms = [("sriov_unpaced", "unpaced", False), ("sriov_mtrdma_1000", "mtrdma1000", True)]
    try:
        vfs = vf_create(node, pf_net, 2)          # VF setup INSIDE try (audit item 1)
        vfs = vf_configure(node, pf_net, vfs)
        vf0, vf1 = vfs[0], vfs[1]
        for rep in range(1, n + 1):
            rows.append({"arm": "s0_es1_vf0", "rep": rep,
                         **s0_solo(agent, vf0, peer, CFG["ip51_pf"], CFG["pf_dev51"],
                                   CFG["pf_gid51"], f"s0_es1_vf0_r{rep}", logdir, rundir, pin=CFG["pin_victim"])})
            rows.append({"arm": "s0_es1_vf1", "rep": rep,
                         **s0_solo(agent, vf1, peer, CFG["ip51_pf"], CFG["pf_dev51"],
                                   CFG["pf_gid51"], f"s0_es1_vf1_r{rep}", logdir, rundir, pin=CFG["pin_victim"])})
            # N5: rotate arm order per rep to average out order effects.
            order = es1_arms[(rep - 1) % 2:] + es1_arms[:(rep - 1) % 2]
            for arm_name, tag, mt in order:
                rows.append({"arm": arm_name, "rep": rep,
                             **_es1_arm(agent, vf0, vf1, rep, tag, logdir, rundir, mt)})
                write_csv(rows, f"{rundir}/results.csv")
    finally:
        vf_teardown(node, pf_net)
    for r in rows:
        r["so_sha256"] = obs["librdma_intercept.so"]["53"]
    return rows


def _es1_arm(agent, vf0, vf1, rep, tag, logdir, rundir, mtrdma):
    node, peer = "53", "51"
    port = CFG["victim_port"]
    srv_pid = None
    mtrdma_on = False
    status_txt = ""
    log(f"E-S1 {tag} rep{rep}: start (mtrdma={mtrdma})")
    try:
        srv_pid = start_server_loop(peer, s0_server_cmd(CFG["pf_dev51"], CFG["pf_gid51"], port),
                                    f"es1_r{rep}_{tag}_srv", logdir)
        log(f"E-S1 {tag} rep{rep}: server pid={srv_pid}; waiting ready")
        server_ready(peer, port, srv_pid)
        log(f"E-S1 {tag} rep{rep}: server ready; starting victim")
        victim = ["taskset", "-c", CFG["pin_victim"]] + \
            s0_client_cmd(vf0["ibdev"], vf0["gid_idx"], port, CFG["ip51_pf"])
        agent.call("start", {"victim": victim})
        log(f"E-S1 {tag} rep{rep}: victim started; warmup 2s")
        time.sleep(2)
        if mtrdma:
            mtrdma_setup(node, [CFG["es1_tenant"]])
            mtrdma_on = True
        churn = {}
        for k in range(CFG["churn_workers"]):
            argv = (["taskset", "-c", str(CFG["pin_churn_base"] + k), CFG["mr_churn_bin"],
                     vf1["ibdev"], str(CFG["es1_churn_n"]), str(CFG["es1_churn_size"]),
                     str(CFG["es1_churn_dur"]), "1"])
            if mtrdma:
                argv = wrap(argv, node, CFG["es1_tenant"]["id"], CFG["es1_tenant"]["name"],
                            "dereg", CFG["es1_tenant"]["pace_ops"])
            churn[f"c{k}"] = argv
        agent.call("start", churn)      # `go` = churn launch (mr_churn has no barrier)
        log(f"E-S1 {tag} rep{rep}: churn started; marking window")
        a = agent.call("mark")
        w = wire(node, CFG["pf_netdev53"])
        vf0_c0 = read_vf_hw_counters(node, vf0["ibdev"], vf0["netdev"])
        vf1_c0 = read_vf_hw_counters(node, vf1["ibdev"], vf1["netdev"])
        pf_c0 = read_vf_hw_counters(node, CFG["pf_dev53"])
        time.sleep(CFG["win_s"])
        z = wire(node, CFG["pf_netdev53"])
        vf0_c1 = read_vf_hw_counters(node, vf0["ibdev"], vf0["netdev"])
        vf1_c1 = read_vf_hw_counters(node, vf1["ibdev"], vf1["netdev"])
        pf_c1 = read_vf_hw_counters(node, CFG["pf_dev53"])
        b = agent.call("mark")
        assert (b - a) >= CFG["win_s"] - 0.5, f"E-S1 window too short: {b - a:.2f}s"
        # wait for all 8 churn workers to actually finish (mr_churn registers 200 x 4 MiB
        # BEFORE its 14-s timed loop, so a fixed dur-win sleep undershoots) -- poll completion.
        data = None
        for _ in range(int((CFG["es1_churn_dur"] + 30) * 2)):
            data = agent.call("data", [a, b])
            if all(data.get(f"c{k}", [None])[0] is not None for k in range(CFG["churn_workers"])):
                break
            time.sleep(0.5)
        if mtrdma:
            status_txt = tenant_status(node, CFG["es1_tenant"]["id"])
        dumped = dump_worker_logs(agent, rundir, f"es1_r{rep}_{tag}",
                                  extra={f"status{CFG['es1_tenant']['id']}": status_txt} if mtrdma else None)
        log(f"E-S1 {tag} rep{rep}: churn finished; {sum(1 for k in range(CFG['churn_workers']) if f'c{k}' in data)} workers")
    finally:
        agent.call("stop")
        if srv_pid is not None:
            kill_server(peer, srv_pid)
        if mtrdma_on:
            mtrdma_teardown(node, [CFG["es1_tenant"]])

    victim_vals = data["victim"][1]
    if len(victim_vals) < 2:
        raise RuntimeError(f"E-S1 {tag} rep{rep}: expected >=2 in-window victim samples, got {victim_vals}")
    proof0 = verify_perftest_vf_proof("\n".join(dumped.get("victim", [])), vf0["ibdev"], vf0["ip"], node,
                                      f"E-S1 {tag} r{rep} victim")
    vf0_d = vf_hw_delta_fields("vf0", vf0_c0, vf0_c1)
    vf1_d = vf_hw_delta_fields("vf1", vf1_c0, vf1_c1)
    pf_d = vf_hw_delta_fields(f"pf{node}_cli", pf_c0, pf_c1)
    if vf0_d["vf0_xmit_data_delta"] <= 0 or vf0_d["vf0_rcv_data_delta"] <= 0:
        raise RuntimeError(f"E-S1 {tag} r{rep}: VF0 HW counters did not advance: {vf0_d}")
    if pf_d[f"pf{node}_cli_xmit_bytes_delta"] > 10_000_000:
        raise RuntimeError(f"E-S1 {tag} r{rep}: unexpected PF client TX during VF run: {pf_d}")
    pairs = 0.0
    got = 0
    for k in range(CFG["churn_workers"]):
        if f"c{k}" in data:
            rows = data[f"c{k}"][3]
            m = re.search(r"CHURN_DONE ops=(\d+) rate=([\d.]+) el=([\d.]+)", " ".join(x for _, x in rows))
            if m:
                pairs += float(m.group(2))
                got += 1
    if got < CFG["churn_workers"]:
        raise RuntimeError(f"E-S1 {tag} rep{rep}: incomplete churn set {got}/{CFG['churn_workers']}")
    wf = wire_row_fields(w, z)
    vic_mean = statistics.mean(victim_vals)
    assert wf["tx_phy_gbps"] > vic_mean, (
        f"E-S1 {tag} rep{rep}: expected tx_phy_gbps > victim_gbps, got {wf['tx_phy_gbps']} <= {vic_mean:.3f}"
    )
    return {"victim_gbps": round(vic_mean, 3),
            "victim_samples": len(victim_vals),
            **wf,
            **vf0_d,
            **vf1_d,
            **pf_d,
            "verified_vf0_gid": ",".join(proof0["gids"]),
            "verified_vf0_dev": ",".join(proof0["devices"]),
            "agg_pairs_per_s": round(pairs, 1)}


# --------------------------------------------------------------------------- #
# E-S2 (Table 7): contention on .51                                            #
# --------------------------------------------------------------------------- #
def run_es2(agent, n, rundir, obs):
    node, peer = "51", "53"
    pf_net = CFG["pf_netdev51"]
    logdir = f"{CFG['remote_log_dir']}/{RUN_ID}"
    # stage binaries once (C.py:79-96)
    norm_sha = stage_norm_reg(node)
    churn_root = f"{CFG['scratch_dir']}/churn"
    churn_bin = build_sync_churn(node, CFG["churn_src"], churn_root)
    rows = []
    es2_arms = [("sriov_native", False), ("sriov_mtrdma", True)]
    try:
        vfs = vf_create(node, pf_net, 2)
        vfs = vf_configure(node, pf_net, vfs)
        vf0, vf1 = vfs[0], vfs[1]
        for rep in range(1, n + 1):
            rows.append({"arm": "s0_es2_vf0", "rep": rep,
                         **s0_solo(agent, vf0, peer, CFG["ip53_pf"], CFG["pf_dev53"],
                                   CFG["pf_gid53"], f"s0_es2_vf0_r{rep}", logdir, rundir)})
            rows.append({"arm": "s0_es2_vf1", "rep": rep,
                         **s0_solo(agent, vf1, peer, CFG["ip53_pf"], CFG["pf_dev53"],
                                   CFG["pf_gid53"], f"s0_es2_vf1_r{rep}", logdir, rundir)})
            # N5: rotate arm order per rep.
            order = es2_arms[(rep - 1) % 2:] + es2_arms[:(rep - 1) % 2]
            for arm, mt in order:
                rows.append({"arm": arm, "rep": rep,
                             **_es2_trial(agent, vf0, vf1, rep, arm, logdir, rundir, mt, churn_bin, churn_root)})
                write_csv(rows, f"{rundir}/results_es2.csv")
    finally:
        vf_teardown(node, pf_net)
    for r in rows:
        r["so_sha256"] = obs["librdma_intercept.so"]["51"]
    return rows, {"norm_reg_sha256": norm_sha, "sync_churn_bin": churn_bin}


def _es2_trial(agent, vf0, vf1, rep, arm, logdir, rundir, mtrdma, churn_bin, churn_root):
    node, peer = "51", "53"
    vport = CFG["victim_port"]
    srv_victim = None
    srv_reads = []
    mtrdma_on = False
    st_pre = st_post = st_arr = ""
    try:
        srv_victim = start_server_loop(peer, victim_server_cmd(CFG["pf_dev53"], CFG["pf_gid53"], vport),
                                       f"es2_r{rep}_{arm}_victim_srv", logdir)
        srv_reads = [start_server_loop(peer, read_server_cmd(CFG["pf_dev53"], CFG["pf_gid53"],
                                                             CFG["read_port_base"] + i),
                                       f"es2_r{rep}_{arm}_read{i}_srv", logdir)
                     for i in range(CFG["read_procs"])]
        server_ready(peer, vport, srv_victim)
        for i in range(CFG["read_procs"]):
            server_ready(peer, CFG["read_port_base"] + i, srv_reads[i])

        # C.py ordering: mtrdma_setup BEFORE victim (audit item 4)
        if mtrdma:
            mtrdma_setup(node, [CFG["es2_tenant_bg"], CFG["es2_tenant_arr"]])
            mtrdma_on = True

        # victim client on VF0 (.51), plain (C.py launch('') is not intercepted)
        agent.call("start", {"victim": victim_client_cmd(vf0["ibdev"], vf0["gid_idx"], vport, CFG["ip53_pf"])})
        time.sleep(3)

        # READ client 1 (port 4001) first with 2 s head start (suite.py/C.py)
        r0 = read_client_cmd(vf1["ibdev"], vf1["gid_idx"], CFG["read_port_base"], CFG["ip53_pf"])
        if mtrdma:
            r0 = wrap(r0, node, CFG["es2_tenant_bg"]["id"], CFG["es2_tenant_bg"]["name"])
        agent.call("start", {"r0": r0})
        time.sleep(2)
        if mtrdma:
            st_pre = tenant_status(node, CFG["es2_tenant_bg"]["id"])
            assert re.search(r"QP:\s+(32|33) / 33", st_pre), st_pre
        rest = {}
        for i in range(1, CFG["read_procs"]):
            argv = read_client_cmd(vf1["ibdev"], vf1["gid_idx"], CFG["read_port_base"] + i, CFG["ip53_pf"])
            if mtrdma:
                argv = wrap(argv, node, CFG["es2_tenant_bg"]["id"], CFG["es2_tenant_bg"]["name"])
            rest[f"r{i}"] = argv
        agent.call("start", rest)
        time.sleep(6)                   # settle (C.py:35)

        # 8 barrier-synced churn on VF1 (pace ONLY churn, not READ -- audit item 4)
        # clear stale barrier files so trial 2+ cannot bypass the barrier (Round-3 fix 3)
        sh(node, f"rm -f {churn_root}/ready.* {churn_root}/go")
        churn_cmds = {}
        for j in range(CFG["churn_workers"]):
            argv = [churn_bin, "-d", vf1["ibdev"], "-n", str(CFG["es2_churn_n"]), "-T", str(CFG["es2_churn_T"])]
            if mtrdma:
                argv = wrap(argv, node, CFG["es2_tenant_bg"]["id"], CFG["es2_tenant_bg"]["name"],
                            "dereg", CFG["es2_tenant_bg"]["pace_ops"])
            churn_cmds[f"m{j}"] = argv
        agent.call("start", churn_cmds)

        # barrier: wait for 8 ready.* then touch go (C.py:38)
        deadline = time.time() + 30
        while time.time() < deadline:
            nready = sh(node, f"ls {churn_root}/ready.* 2>/dev/null | wc -l", check=False).strip()
            if nready == str(CFG["churn_workers"]):
                break
            time.sleep(0.05)
        else:
            raise RuntimeError("E-S2 barrier timeout waiting for 8 ready.* files")
        sh(node, f"touch {churn_root}/go")

        a = agent.call("mark")
        w = wire(peer, CFG["pf_netdev53"])   # physical RX on .53 receiver NIC
        vf0_c0 = read_vf_hw_counters(node, vf0["ibdev"], vf0["netdev"])
        vf1_c0 = read_vf_hw_counters(node, vf1["ibdev"], vf1["netdev"])
        pf_c0 = read_vf_hw_counters(node, CFG["pf_dev51"])
        time.sleep(0.5)
        # 500-MR arrival on VF0 (.51) 0.5 s after go (C.py:42)
        arr_argv = [CFG["scratch_dir"] + "/norm_reg", "-d", vf0["ibdev"], "-n", str(CFG["arrival_n"]),
                    "-s", str(CFG["arrival_size"]), "-w", str(CFG["arrival_w"])]
        if mtrdma:
            arr_argv = wrap(arr_argv, node, CFG["es2_tenant_arr"]["id"], CFG["es2_tenant_arr"]["name"])
        agent.call("start", {"arrival": arr_argv})

        time.sleep(max(0.0, CFG["win_s"] - (time.monotonic() - w[0])))
        z = wire(peer, CFG["pf_netdev53"])
        vf0_c1 = read_vf_hw_counters(node, vf0["ibdev"], vf0["netdev"])
        vf1_c1 = read_vf_hw_counters(node, vf1["ibdev"], vf1["netdev"])
        pf_c1 = read_vf_hw_counters(node, CFG["pf_dev51"])
        b = agent.call("mark")
        assert (b - a) >= CFG["win_s"] - 0.5, f"E-S2 window too short: {b - a:.2f}s"
        time.sleep(2)
        if mtrdma:
            st_post = tenant_status(node, CFG["es2_tenant_bg"]["id"])
            st_arr = tenant_status(node, CFG["es2_tenant_arr"]["id"])
        data = agent.call("data", [a, b])
        extra = {"status61_pre": st_pre, "status61_post": st_post, "status62_post": st_arr} if mtrdma else None
        dumped = dump_worker_logs(agent, rundir, f"es2_r{rep}_{arm}", extra=extra)
    finally:
        agent.call("stop")
        if srv_victim is not None:
            kill_server(peer, srv_victim)
        for pid in srv_reads:
            kill_server(peer, pid)
        if mtrdma_on:
            mtrdma_teardown(node, [CFG["es2_tenant_bg"], CFG["es2_tenant_arr"]])

    # validation (C.py:51-66)
    def result(k, pattern):
        rc, _, errs, rows = data.pop(k)
        full_txt = " ".join(dumped.get(k, []))
        assert "Failed to open log file" not in full_txt, k
        m = re.search(pattern, full_txt)
        assert rc in (0, None) and m, (k, rc, rows[-2:])
        return m

    # incomplete worker set check (audit item 4): exactly 8 churn + 1 arrival present
    mkeys = [k for k in data if k.startswith("m")]
    if len(mkeys) != CFG["churn_workers"]:
        raise RuntimeError(f"E-S2 {arm} rep{rep}: churn worker set {len(mkeys)} != {CFG['churn_workers']}")
    if "arrival" not in data:
        raise RuntimeError(f"E-S2 {arm} rep{rep}: arrival worker missing")

    arr = result("arrival", r"NORMAL_REG ok=(\d+) fail=(\d+) total_ms=([\d.]+)")
    assert int(arr.group(1)) + int(arr.group(2)) == CFG["arrival_n"]
    pairs = 0
    for j in range(CFG["churn_workers"]):
        m = result(f"m{j}", r"EXP3 reg_ok=(\d+) reg_fail=(\d+) dereg_ok=(\d+) elapsed_s=([\d.]+)")
        assert int(m.group(1)) == int(m.group(3)) and float(m.group(4)) >= CFG["es2_churn_T"] - 0.5
        pairs += int(m.group(3))
    assert pairs > 0

    victim_vals = data.get("victim", [None, []])[1]
    assert len(victim_vals) >= 2
    proof0 = verify_perftest_vf_proof("\n".join(dumped.get("victim", [])), vf0["ibdev"], vf0["ip"], node,
                                      f"E-S2 {arm} r{rep} victim")
    read_admitted = 0
    denied_err = []
    read_gids = set()
    read_devs = set()
    for i in range(CFG["read_procs"]):
        rc, vals, errs, rows = data.get(f"r{i}", [None, [], [], []])
        joined = "\n".join(dumped.get(f"r{i}", []))
        if vals:
            read_admitted += 1
            pr = verify_perftest_vf_proof(joined, vf1["ibdev"], vf1["ip"], node,
                                          f"E-S2 {arm} r{rep} read r{i}", require_gid=True)
            read_gids.update(pr["gids"])
            read_devs.update(pr["devices"])
        else:
            verify_perftest_vf_proof(joined, vf1["ibdev"], vf1["ip"], node,
                                     f"E-S2 {arm} r{rep} blocked r{i}", require_gid=False)
            if mtrdma and not (
                "RDMA_INTERCEPT" in joined
                and re.search(
                    r"(create.*QP.*(Operation not permitted|Permission denied)|Unable to create QP\.|Failed to create QP\.)",
                    joined, re.I,
                )
            ):
                denied_err.append(i)
    if mtrdma and denied_err:
        raise RuntimeError(f"blocked READ clients lack QP denial string: {denied_err}")
    if mtrdma and read_admitted != 1:
        raise RuntimeError(f"MTRDMA READ health: {read_admitted}/{CFG['read_procs']} admitted (expected 1)")
    if not mtrdma and read_admitted != CFG["read_procs"]:
        raise RuntimeError(f"native READ health: {read_admitted}/{CFG['read_procs']} admitted (expected all)")

    vf0_d = vf_hw_delta_fields("vf0", vf0_c0, vf0_c1)
    vf1_d = vf_hw_delta_fields("vf1", vf1_c0, vf1_c1)
    pf_d = vf_hw_delta_fields(f"pf{node}_cli", pf_c0, pf_c1)
    if vf0_d["vf0_xmit_data_delta"] <= 0 or vf0_d["vf0_rcv_data_delta"] <= 0:
        raise RuntimeError(f"E-S2 {arm} r{rep}: VF0 HW counters did not advance: {vf0_d}")
    if vf1_d["vf1_xmit_data_delta"] <= 0 or vf1_d["vf1_rcv_data_delta"] <= 0:
        raise RuntimeError(f"E-S2 {arm} r{rep}: VF1 HW counters did not advance: {vf1_d}")
    if pf_d[f"pf{node}_cli_xmit_bytes_delta"] > 10_000_000:
        raise RuntimeError(f"E-S2 {arm} r{rep}: unexpected PF client TX during VF run: {pf_d}")

    wf = wire_row_fields(w, z)
    vic_mean = statistics.mean(victim_vals)
    if mtrdma:
        assert wf["rx_phy_gbps"] > vic_mean, (
            f"E-S2 {arm} rep{rep}: expected rx_phy_gbps > victim_gbps, got {wf['rx_phy_gbps']} <= {vic_mean:.3f}"
        )

    return {
        "victim_gbps": round(vic_mean, 3),
        "victim_samples": len(victim_vals),
        **wf,
        **vf0_d,
        **vf1_d,
        **pf_d,
        "verified_vf0_gid": ",".join(proof0["gids"]),
        "verified_vf0_dev": ",".join(proof0["devices"]),
        "verified_vf1_gid": ",".join(sorted(read_gids)),
        "verified_vf1_dev": ",".join(sorted(read_devs)),
        "qp_admitted_procs": read_admitted,
        "mr_churn_pairs": pairs,
        "arrival_ok": int(arr.group(1)),
        "arrival_fail": int(arr.group(2)),
        "arrival_ms": round(float(arr.group(3)), 2),
    }


# --------------------------------------------------------------------------- #
# Output                                                                        #
# --------------------------------------------------------------------------- #
def write_csv(rows, path):
    if not rows:
        return
    cols = []
    for r in rows:
        for c in r:
            if c not in cols:
                cols.append(c)
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)
    log(f"wrote {path} ({len(rows)} rows)")


def main():
    global RUN_ID
    ap = argparse.ArgumentParser(description="Audited SR-IOV baseline runner (Track 2)")
    ap.add_argument("--mode", required=True, choices=["pilot", "formal", "rollback-only"])
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    CFG["out_root"] = args.out or CFG["out_root"]
    n = 1 if args.mode == "pilot" else 5
    host = socket.gethostname()
    log(f"orchestrator host={host}; mode={args.mode} n={n}")

    if args.mode == "rollback-only":
        for node in ("53", "51"):
            acquire_lock(node)
        try:
            snaps = {}
            for node, net in (("53", CFG["pf_netdev53"]), ("51", CFG["pf_netdev51"])):
                snaps[node] = vf_teardown(node, net)
            log(f"rollback-only snapshots: {json.dumps(snaps, sort_keys=True)}")
            return 0
        finally:
            for node in ("51", "53"):
                release_lock(node)

    for node in ("53", "51"):
        acquire_lock(node)
    agent = None
    rundir = None
    manifest = None
    status = "ok"
    err_msg = None
    try:
        cleancheck()
        # N6: remove stale /tmp/sriov_logs from prior failed pilots on both hosts.
        for _n in ("53", "51"):
            sh(_n, f"rm -rf {CFG['remote_log_dir']} && mkdir -p {CFG['remote_log_dir']}", check=False)
        obs = verify_frozen_sha()          # unconditional (no bypass flag)
        pre = {node: pf_snapshot(node) for node in ("53", "51")}
        for node in ("53", "51"):
            if pre[node]["numvfs"] != "0":
                raise RuntimeError(f"pre-flight: .{node} sriov_numvfs={pre[node]['numvfs']} != 0")
        log(f"pre-flight PF snapshots: {json.dumps(pre, sort_keys=True)}")

        RUN_ID = _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        rundir = f"{CFG['out_root']}/{RUN_ID}_{args.mode}"
        os.makedirs(rundir, exist_ok=True)
        manifest = {"generated": _dt.datetime.now().isoformat(), "mode": args.mode, "n": n,
                    "cfg": CFG, "pf_pre": pre, "observed_sha": obs, "runs": [], "staged": {},
                    "remote_log_dir": f"{CFG['remote_log_dir']}/{RUN_ID}"}

        rows = []                       # outside try so the finally can persist partial rows
        try:
            agent = Agent("51")
            local_agent = Agent("53")
            rows += run_es1(local_agent, n, rundir, obs)   # Fig.5: VFs on .53
            es2_rows, staged2 = run_es2(agent, n, rundir, obs)  # Table 7: VFs on .51
            rows += es2_rows
            manifest["staged"].update(staged2)
            write_csv(rows, f"{rundir}/results.csv")
            # N2/N3: archive per-worker stdout + line-buffered server logs from both nodes.
            try:
                rld = f"{CFG['remote_log_dir']}/{RUN_ID}"
                sh("53", f"test -d {rld} && tar -czf {rundir}/server_logs_53.tar.gz -C {rld} . || true", check=False)
                sh("51", f"test -d {rld} && tar -czf /tmp/sriov_srv51_{RUN_ID}.tar.gz -C {rld} . || true", check=False)
                sp.run(["scp", "-q", "-oBatchMode=yes", f"{CFG['host51']}:/tmp/sriov_srv51_{RUN_ID}.tar.gz",
                        f"{rundir}/server_logs_51.tar.gz"], check=False)
                sh("51", f"rm -f /tmp/sriov_srv51_{RUN_ID}.tar.gz", check=False)
                sh("53", f"tar -czf {rundir}/sriov_formal_v2_raw_20261225.tar.gz -C {rundir} "
                         f"worker_logs results.csv server_logs_53.tar.gz server_logs_51.tar.gz 2>/dev/null || true",
                   check=False)
            except Exception as ae:
                log(f"WARN: archive step error: {ae}")
            status = "ok"
        except Exception as e:
            status = "failed"
            err_msg = f"{type(e).__name__}: {e}"
            log(f"FAILED: {err_msg}")
        finally:
            # persist manifest (incl. partial rows) + post-rollback snapshots + pf compare
            manifest["runs"] = rows
            try:
                post = {node: pf_snapshot(node) for node in ("53", "51")}
                manifest["pf_post"] = post
                if status == "ok":
                    for node in ("53", "51"):
                        compare_pf(pre[node], post[node])
            except Exception as pe:
                manifest["pf_post_error"] = str(pe)
            manifest["status"] = status
            if err_msg:
                manifest["error"] = err_msg
            try:
                (Path(rundir) / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True))
                log(f"manifest persisted at {rundir}/manifest.json (status={status})")
            except Exception:
                pass
            try:
                cleancheck()
            except Exception:
                pass
        if status == "failed":
            raise RuntimeError(err_msg)
        return 0
    finally:
        if agent is not None:
            agent.close()
        for node in ("51", "53"):
            release_lock(node)


if __name__ == "__main__":
    sys.exit(main())
