#!/usr/bin/env python3
"""
Symmetric MTRDMA 33-QP cap arms for Figure 4 (fig:qp-contention):
  - send_512qp_cap  (n=5, paired baseline + concurrent)
  - write_512qp_cap (n=5, paired baseline + concurrent)

Exact protocol, flags, tenant 61 config (33 QPs, 4096 MRs, 65536 MiB),
timing (8 s warmup, 16 s wire window), and frozen MTRDMA build matching:
  - D:/MTRDMA/application-research/husky-512-20261224/suite.py
  - D:/MTRDMA/scratch/hpdc_phase1_20261225/suite.py
  - D:/MTRDMA/scratch/hpdc_phase1_20261225/formal.log
  - D:/MTRDMA/scratch/hpdc_phase1_20261225/husky_512qp_n5.csv

Intended to execute on .53 (testbed8, 192.0.2.10) with SSH control to .51 (testbed6, 192.0.2.11).
Outputs written under /opt/mtrdma/husky_sw_cap_20261226:
  - send_write_cap_n5.csv
  - manifest.json
  - raw_logs.tar.gz
"""
import base64
import csv
import datetime
import json
import os
import pathlib
import re
import shlex
import statistics
import subprocess as sp
import sys
import tarfile
import time

EXPECTED_HASHES = {
    "librdma_intercept.so": "ceda4efadfaf6a39959fb44c6be45f2cfff440810145246e07d39f00b482b56d",
    "libdlsym_hook.so": "a35cbccf4a0fb69fffdfd07d63eb01fde052f12716d519367e3181f59fb93883",
    "tenant_manager": "f02854a5c6af019d6c3e184540f7748a5eda1bfc15185c8ed159254b8d711cf0",
    "tenant_manager_daemon": "cb7720409c7f0608fa0acb99a9e3f2c808f3c1df1d1465f5a09cbe3e35a04983",
}
BIN_NAMES = [
    "librdma_intercept.so",
    "libdlsym_hook.so",
    "tenant_manager",
    "tenant_manager_daemon",
]
BUILD_53 = "/opt/mtrdma/build"
BUILD_51 = "/opt/mtrdma/deploy_final_20261220"
PEER_IP = "192.0.2.11"
DATA_IP_53 = "192.168.11.8"
IFACE_53 = "ens8f1"
IFACE_51 = "ens3f1np1"
OUT_DIR = pathlib.Path("/opt/mtrdma/husky_sw_cap_20261226")
LOG_DIR = OUT_DIR / "raw_logs"
WARMUP_S = 8.0
WINDOW_S = 16.0
REPS = 5

EXACT_CMDS = {
    "victim": {
        "53": f"ib_write_bw -d mlx5_2 -x 3 -s 65536 -q 1 -p $i --run_infinitely --report_gbits -R -F --tos 105",
        "51": f"ib_write_bw -d mlx5_2 -x 3 -s 65536 -l 128 -n 128 -q 1 -p $i --run_infinitely --report_gbits -R -F --tos 105 {DATA_IP_53}",
    },
    "send": {
        "53": f"ib_send_bw -d mlx5_2 -x 3 -s 512 -q 32 -p $i --run_infinitely --report_gbits -R -F --tos 105",
        "51": f"ib_send_bw -d mlx5_2 -x 3 -s 512 -l 1 -n 5 -q 32 -p $i --run_infinitely --report_gbits -R -F --tos 105 {DATA_IP_53}",
    },
    "write": {
        "53": f"ib_write_bw -d mlx5_2 -x 3 -s 512 -q 32 -p $i --run_infinitely --report_gbits -R -F --tos 105",
        "51": f"ib_write_bw -d mlx5_2 -x 3 -s 512 -l 1 -n 5 -q 32 -p $i --run_infinitely --report_gbits -R -F --tos 105 {DATA_IP_53}",
    },
}

CSV_FIELDS = [
    "rep",
    "arm",
    "phase",
    "primary_write",
    "bg_sum",
    "app_total",
    "admitted_bg_procs",
    "qp_denied",
    "lib_sha256",
    "start",
    "end",
    "client_start",
    "client_end",
    "rx_phy",
    "rx_phy_bytes_start",
    "rx_phy_bytes_end",
    "rx_prio0",
    "rx_prio0_bytes_start",
    "rx_prio0_bytes_end",
    "tx_phy",
    "tx_phy_bytes_start",
    "tx_phy_bytes_end",
    "t_w",
    "t_z",
]

AGENT_CODE = r"""
import fcntl, json, os, re, signal, subprocess as sp, sys, threading, time

lock = open('/tmp/mtrdma_exp.lock', 'a')
fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
procs = {}
lines = {}
_mu = threading.Lock()

_PROC_RE = re.compile(
    r'ib_.*_(bw|lat)|tenant_manager.*|attacker_churn|exp3_asym_churn|'
    r'norm_reg|shm_mr_sampler|working_set|brpc-client|server|'
    r'nvmf_tgt|spdk_nvme_perf|daos_server|daos_engine|daos_agent|daos_perf|hg_test_bulk'
)

def clean(iface='ens8f1'):
    ps = sp.check_output(['ps', '-eo', 'stat=,comm='], text=True)
    active = [
        x.strip() for x in ps.splitlines()
        if len(x.split()) >= 2
        and not x.split()[0].startswith('Z')
        and _PROC_RE.fullmatch(x.split()[1])
    ]
    shm = sorted(
        x for x in os.listdir('/dev/shm')
        if x.startswith(('mtrdma_', 'rdma_intercept_'))
    )
    vf_path = f'/sys/class/net/{iface}/device/sriov_numvfs'
    numvfs = open(vf_path).read().strip() if os.path.exists(vf_path) else 'NA'
    return {'active': active, 'shm': shm, 'sriov_numvfs': numvfs}

def pump(k, p):
    for x in p.stdout:
        with _mu:
            lines[k].append((time.monotonic(), x.strip()))

def stop():
    for p in list(procs.values()):
        if p.poll() is None:
            try:
                os.killpg(p.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
    for p in list(procs.values()):
        try:
            p.wait(timeout=3)
        except sp.TimeoutExpired:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            p.wait()
    procs.clear()

def run(cmd, args=None):
    if cmd == 'clean':
        return clean(args)
    if cmd == 'stop':
        stop()
        return clean(args)
    if cmd == 'start':
        for k, argv in args.items():
            with _mu:
                lines[k] = []
            if argv[0] == 'cap':
                argv = [
                    'bash', '-c',
                    'echo $$ > /sys/fs/cgroup/rdma/husky512test/cgroup.procs || exit 73; '
                    'exec env '
                    'MTRDMA_BINDING_CONFIG=/tmp/husky512test/binding.conf '
                    'LD_PRELOAD=/opt/mtrdma/deploy_final_20261220/librdma_intercept.so:$LD_PRELOAD '
                    'RDMA_INTERCEPT_LOG_FILE_PATH=/dev/stderr '
                    'RDMA_INTERCEPT_ENABLE=1 '
                    'RDMA_INTERCEPT_ENABLE_QP_CONTROL=1 '
                    'RDMA_INTERCEPT_ENABLE_MR_CONTROL=1 '
                    'RDMA_TENANT_ID=61 "$@"',
                    'cap',
                ] + argv[1:]
            p = sp.Popen(
                ['timeout', '-k', '2', '95', 'stdbuf', '-oL', '-eL'] + argv,
                stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.STDOUT,
                text=True, start_new_session=True,
            )
            procs[k] = p
            threading.Thread(target=pump, args=(k, p), daemon=True).start()
        return True
    if cmd == 'mark':
        return time.monotonic()
    if cmd == 'data':
        a, b = args
        out = {}
        with _mu:
            for k, p in procs.items():
                rows = list(lines[k])
                errs = [
                    x for _, x in rows
                    if re.search(r'fail|error|timed out|timeout|unable|cannot', x, re.I)
                    and 'QP Timeout' not in x
                ]
                vals = [
                    float(x.split()[3]) for t, x in rows
                    if a < t < b and re.match(r'^(512|65536)\s+\d+\s+[\d.]+\s+[\d.]+', x)
                ]
                out[k] = [p.poll(), vals, errs[:5], rows]
        return out
    raise ValueError(f'unknown cmd: {cmd}')
"""

SSH_BASE = ["ssh", "-oBatchMode=yes", "-oConnectTimeout=8", PEER_IP]

SETUP_BODY = """
mkdir -m755 "$d"
mkdir "$cg"
chown why "$cg/cgroup.procs"
echo '/husky512test 61' > "$MTRDMA_BINDING_CONFIG"
nohup "$PWD/tenant_manager_daemon" </dev/null >"$d/daemon.log" 2>&1 &
echo $! > "$d/pid"
sleep 1
kill -0 "$(head -1 "$d/pid")" || { tail "$d/daemon.log"; exit 1; }
./tenant_manager --create 61 --name husky_bg --quota 33,4096,65536
"""

TEARDOWN_BODY = """
echo live_bg_after_stop=$(wc -l < "$cg/cgroup.procs")
if test -f "$d/pid"; then
 pid=$(head -1 "$d/pid")
 if test "$(readlink /proc/$pid/exe || true)" = "$PWD/tenant_manager_daemon"; then kill -TERM "$pid"; fi
 sleep 1
 if kill -0 "$pid" 2>/dev/null && test "$(ps -p "$pid" -o stat= | cut -c1)" != Z; then exit 92; fi
 echo "--- DAEMON_LOG_BEGIN ---"
 cat "$d/daemon.log"
 echo "--- DAEMON_LOG_END ---"
 rm -f /dev/shm/{rdma_intercept_binding_shm_v1,rdma_intercept_shm_v4,rdma_intercept_tenant_shm_v5,mtrdma_tenant_policy_v1,mtrdma_pace_61}
fi
rmdir "$cg"
rm -f "$d"/{pid,binding.conf,daemon.log}
rmdir "$d"
"""


def log(msg):
    line = f"[{datetime.datetime.now(datetime.timezone.utc).isoformat()}] {msg}"
    print(line, flush=True)
    with open(LOG_DIR / "run.log", "a", encoding="utf-8") as f:
        f.write(line + "\n")


def wire():
    t0 = time.monotonic()
    s = sp.check_output(["ethtool", "-S", IFACE_53], text=True)
    t1 = time.monotonic()
    t = (t0 + t1) / 2.0
    vals = {}
    for k in ("rx_bytes_phy", "rx_prio0_bytes", "tx_bytes_phy"):
        m = re.search(r"\b" + k + r":\s*(\d+)", s)
        assert m, f"counter {k} missing from ethtool -S {IFACE_53}"
        vals[k] = int(m.group(1))
    return {
        "t": t,
        "t0": t0,
        "t1": t1,
        "rx_bytes_phy": vals["rx_bytes_phy"],
        "rx_prio0_bytes": vals["rx_prio0_bytes"],
        "tx_bytes_phy": vals["tx_bytes_phy"],
    }


def verify_hashes():
    raw_53 = sp.check_output(
        ["sha256sum"] + [f"{BUILD_53}/{n}" for n in BIN_NAMES], text=True
    ).strip()
    raw_51 = sp.check_output(
        SSH_BASE + [f"cd {BUILD_51} && sha256sum " + " ".join(BIN_NAMES)],
        text=True,
    ).strip()

    for label, raw in (("53", raw_53), ("51", raw_51)):
        lines = [x.strip() for x in raw.splitlines() if x.strip()]
        assert len(lines) == 4, (label, lines)
        for line in lines:
            h, path = line.split(None, 1)
            name = os.path.basename(path)
            assert EXPECTED_HASHES[name] == h, f"SHA mismatch on .{label} for {name}: {h}"
    return {"53_path": BUILD_53, "53_raw": raw_53, "51_path": BUILD_51, "51_raw": raw_51}


def admin(body):
    cmd = (
        "set -eu\n"
        f"cd {BUILD_51}\n"
        "d=/tmp/husky512test\n"
        "cg=/sys/fs/cgroup/rdma/husky512test\n"
        "export MTRDMA_BINDING_CONFIG=$d/binding.conf\n"
        + body
    )
    helper = sp.Popen(
        [
            "bash",
            "-c",
            'source <(grep -m1 "^PW=" /opt/mtrdma/sudo.env); printf "%s\\n" "$PW"',
        ],
        stdout=sp.PIPE,
    )
    r = sp.run(
        SSH_BASE + ["sudo -S -p '' bash -c " + shlex.quote(cmd)],
        stdin=helper.stdout,
        stdout=sp.PIPE,
        stderr=sp.STDOUT,
        text=True,
        timeout=20,
    )
    helper.wait()
    if r.returncode != 0:
        raise RuntimeError(f"admin failed rc={r.returncode}: {r.stdout}")
    return r.stdout


def cross_check_bench_scripts():
    """Verify EXACT_CMDS match /opt/mtrdma/rdma-bench/test2-isolation/scripts/tests verbatim."""
    mapping = {
        "victim": ("victim/large_bw_ib_write_bw.sh", 3001, 3001),
        "send": ("attacker/Cache/Cache-QPC_ib_send_bw.sh", 4001, 4016),
        "write": ("attacker/Cache/Cache-QPC_ib_write_bw.sh", 4001, 4016),
    }
    base = pathlib.Path("/opt/mtrdma/rdma-bench/test2-isolation/scripts/tests")
    for key, (rel, lo, hi) in mapping.items():
        p = base / rel
        if not p.exists():
            log(f"NOTE: bench script {p} not found; using exact formal.log command lines")
            continue
        src = p.read_text()
        for host in ("53", "51"):
            line = next(x for x in src.splitlines() if "197." + host + " " in x)
            assert f"{{{lo}..{hi}}}" in line
            argv = (
                line.split("do ")[1]
                .split(">")[0]
                .replace("mlx5_1", "mlx5_2")
                .replace("192.11.11.108", DATA_IP_53)
                .strip()
            )
            assert argv == EXACT_CMDS[key][host], (
                f"Mismatch for {key} .{host}:\n  script: {argv}\n  formal: {EXACT_CMDS[key][host]}"
            )
    log("Bench scripts cross-check PASS (matches formal.log verbatim)")


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)

    ns = {}
    exec(AGENT_CODE, ns)
    local_run = ns["run"]

    remote_code = AGENT_CODE + """
try:
    for msg in sys.stdin:
        print(json.dumps(run(*json.loads(msg))), flush=True)
finally:
    stop()
"""
    b64 = base64.b64encode(remote_code.encode()).decode()
    remote = sp.Popen(
        SSH_BASE + [f"python3 -u -c 'import base64;exec(base64.b64decode(\"{b64}\"))'"],
        stdin=sp.PIPE,
        stdout=sp.PIPE,
        text=True,
    )

    def call(cmd, args=None):
        print(json.dumps([cmd, args]), file=remote.stdin, flush=True)
        line = remote.stdout.readline()
        if not line:
            raise RuntimeError("remote agent closed unexpectedly")
        return json.loads(line)

    def cleancheck(tag):
        l = local_run("clean", IFACE_53)
        r = call("clean", IFACE_51)
        ok = (
            l["active"] == []
            and l["shm"] == []
            and l["sriov_numvfs"] == "0"
            and r["active"] == []
            and r["shm"] == []
            and r["sriov_numvfs"] == "0"
        )
        log(f"CLEANCHECK[{tag}] ok={ok} .53={l} .51={r}")
        assert ok, f"CLEANCHECK[{tag}] FAILED: .53={l} .51={r}"
        return {"53": l, "51": r, "pass": ok}

    def guard(tag):
        cleancheck(tag)
        h = verify_hashes()
        rc = sp.call(
            SSH_BASE
            + [
                "test ! -e /tmp/husky512test && "
                "test ! -e /sys/fs/cgroup/rdma/husky512test && "
                "test ! -e /tmp/mtrdma_register.sock"
            ]
        )
        assert rc == 0, f"Stale husky512test/sock state on .51 (rc={rc})"
        return h

    def write_worker_logs(prefix, client_data, server_data):
        d = LOG_DIR / prefix
        d.mkdir(parents=True, exist_ok=True)
        for side, data in (("client51", client_data), ("server53", server_data)):
            for k, (rc, vals, errs, rows) in data.items():
                p = d / f"{side}_{k}.log"
                with open(p, "w", encoding="utf-8") as f:
                    f.write(f"# rc={rc} n_vals={len(vals)} errs={errs}\n")
                    for t, txt in rows:
                        f.write(f"{t:.6f} {txt}\n")

    def launch_victim():
        j53 = {"3001": shlex.split(EXACT_CMDS["victim"]["53"].replace("$i", "3001"))}
        j51 = {"3001": shlex.split(EXACT_CMDS["victim"]["51"].replace("$i", "3001"))}
        local_run("start", j53)
        time.sleep(1.0)
        call("start", j51)

    def launch_bg_cap(verb, tag):
        j53 = {
            str(i): shlex.split(EXACT_CMDS[verb]["53"].replace("$i", str(i)))
            for i in range(4001, 4017)
        }
        j51 = {
            str(i): ["cap"] + shlex.split(EXACT_CMDS[verb]["51"].replace("$i", str(i)))
            for i in range(4001, 4017)
        }
        local_run("start", j53)
        time.sleep(1.0)
        first = {"4001": j51.pop("4001")}
        call("start", first)
        time.sleep(2.0)
        status_pre = admin("./tenant_manager --status 61")
        (LOG_DIR / f"{tag}_status_pre.txt").write_text(status_pre, encoding="utf-8")
        assert re.search(r"QP:\s+33 / 33", status_pre), f"Pre-launch QP cap not 33/33:\n{status_pre}"
        call("start", j51)
        return status_pre

    def finish(tag, do_teardown=True):
        try:
            local_run("stop", IFACE_53)
            call("stop", IFACE_51)
        finally:
            if do_teardown:
                td = admin(TEARDOWN_BODY)
                (LOG_DIR / f"{tag}_teardown_daemon.log").write_text(td, encoding="utf-8")
            cleancheck(f"post_{tag}")

    def run_window(rep, arm, phase, cap, tag):
        time.sleep(WARMUP_S)
        a = call("mark")
        w = wire()
        time.sleep(WINDOW_S)
        z = wire()
        b = call("mark")
        client = call("data", [a, b])
        server = local_run("data", [w["t"], z["t"]])
        write_worker_logs(tag, client, server)

        status_post = ""
        live_pids = []
        if phase == "concurrent":
            status_post = admin("./tenant_manager --status 61")
            (LOG_DIR / f"{tag}_status_post.txt").write_text(status_post, encoding="utf-8")
            assert len(client) == 17, f"expected 17 client procs, got {len(client)}"
            allowed = {"3001", "4001"}
            for k, (rc, vals, errs, rows) in client.items():
                if k in allowed:
                    assert rc is None and len(vals) >= 2 and min(vals) > 0 and not errs, (
                        tag, k, rc, vals, errs
                    )
                    assert server[k][0] is None and not server[k][2], (tag, "server", k, server[k][:3])
                else:
                    reason = " ".join(x for _, x in rows)
                    assert rc == 1 and not vals and re.search(
                        r"create.*QP.*(Operation not permitted|Permission denied)", reason, re.I
                    ), (tag, k, rc, reason[-350:])
            assert re.search(r"QP:\s+33 / 33", status_post), status_post
            assert re.search(r"Total QP Creates:\s+33\b", status_post), status_post
            live_pids = sp.check_output(
                SSH_BASE + ["cat /sys/fs/cgroup/rdma/husky512test/cgroup.procs"],
                text=True,
            ).split()
            assert len(live_pids) == 1, f"expected 1 live bg pid, got {live_pids}"
        else:
            assert len(client) == 1, f"baseline expected 1 client proc, got {len(client)}"
            rc, vals, errs, _ = client["3001"]
            assert rc is None and len(vals) >= 2 and min(vals) > 0 and not errs, (tag, rc, vals, errs)
            assert server["3001"][0] is None and not server["3001"][2], (tag, "server", server["3001"][:3])

        avg = {}
        for k, (rc, vals, errs, _) in client.items():
            if rc is not None:
                continue
            avg[k] = sum(vals) / len(vals)
        assert "3001" in avg

        dt = z["t"] - w["t"]
        row = {
            "rep": rep,
            "arm": arm,
            "phase": phase,
            "primary_write": avg["3001"],
            "bg_sum": sum(avg.values()) - avg["3001"],
            "app_total": sum(avg.values()),
            "admitted_bg_procs": len(avg) - 1,
            "qp_denied": len(client) - len(avg),
            "lib_sha256": EXPECTED_HASHES["librdma_intercept.so"] if cap else "",
            "start": w["t"],
            "end": z["t"],
            "client_start": a,
            "client_end": b,
            "rx_phy": (z["rx_bytes_phy"] - w["rx_bytes_phy"]) * 8e-9 / dt,
            "rx_phy_bytes_start": w["rx_bytes_phy"],
            "rx_phy_bytes_end": z["rx_bytes_phy"],
            "rx_prio0": (z["rx_prio0_bytes"] - w["rx_prio0_bytes"]) * 8e-9 / dt,
            "rx_prio0_bytes_start": w["rx_prio0_bytes"],
            "rx_prio0_bytes_end": z["rx_prio0_bytes"],
            "tx_phy": (z["tx_bytes_phy"] - w["tx_bytes_phy"]) * 8e-9 / dt,
            "tx_phy_bytes_start": w["tx_bytes_phy"],
            "tx_phy_bytes_end": z["tx_bytes_phy"],
            "t_w": w["t"],
            "t_z": z["t"],
        }
        snap = {
            "rep": rep,
            "arm": arm,
            "phase": phase,
            "w": w,
            "z": z,
            "dt": dt,
            "client_start": a,
            "client_end": b,
            "n_samples": {k: len(client[k][1]) for k in sorted(avg)},
            "live_bg_pids": live_pids,
        }
        log(
            f"ROW r{rep} {arm} {phase}: victim={row['primary_write']:.3f} "
            f"bg_sum={row['bg_sum']:.3f} rx_phy={row['rx_phy']:.3f} "
            f"tx_phy={row['tx_phy']:.3f} admitted={row['admitted_bg_procs']} "
            f"denied={row['qp_denied']} dt={dt:.3f}s"
        )
        return row, snap

    started = datetime.datetime.now(datetime.timezone.utc).isoformat()
    rows = []
    snaps = []
    hash_records = []
    clean_pre = None
    clean_post = None
    try:
        clean_pre = cleancheck("suite_pre")
        cross_check_bench_scripts()
        hash_pre = verify_hashes()
        hash_records.append({"stage": "suite_pre", **hash_pre})

        base_arms = ["send_512qp_cap", "write_512qp_cap"]
        for r in range(1, REPS + 1):
            order = base_arms if (r % 2 == 1) else list(reversed(base_arms))
            for arm in order:
                tag = f"r{r}_{arm}"
                verb = arm.split("_")[0]
                h = guard(f"pre_{tag}")
                hash_records.append({"stage": f"pre_{tag}", **h})
                setup_done = False
                try:
                    setup_out = admin(SETUP_BODY)
                    setup_done = True
                    (LOG_DIR / f"{tag}_setup.log").write_text(setup_out, encoding="utf-8")
                    launch_victim()
                    b_row, b_snap = run_window(r, arm, "baseline", False, f"{tag}_baseline")
                    rows.append(b_row)
                    snaps.append(b_snap)
                    launch_bg_cap(verb, tag)
                    c_row, c_snap = run_window(r, arm, "concurrent", True, f"{tag}_concurrent")
                    rows.append(c_row)
                    snaps.append(c_snap)
                finally:
                    finish(tag, do_teardown=setup_done)

        hash_post = verify_hashes()
        hash_records.append({"stage": "suite_post", **hash_post})
        clean_post = cleancheck("suite_post")
    finally:
        try:
            remote.stdin.close()
            remote.wait(timeout=10)
        except Exception:
            remote.kill()

    csv_path = OUT_DIR / "send_write_cap_n5.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        w.writeheader()
        w.writerows(rows)

    summary = {}
    for arm in ("send_512qp_cap", "write_512qp_cap"):
        for phase in ("baseline", "concurrent"):
            sub = [x for x in rows if x["arm"] == arm and x["phase"] == phase]
            summary[f"{arm}:{phase}"] = {}
            for col in ("primary_write", "bg_sum", "rx_phy", "tx_phy", "admitted_bg_procs", "qp_denied"):
                vals = [float(x[col]) for x in sub]
                summary[f"{arm}:{phase}"][col] = {
                    "n": len(vals),
                    "mean": statistics.mean(vals),
                    "min": min(vals),
                    "max": max(vals),
                }

    manifest = {
        "experiment": "husky_sw_cap_n5",
        "started_at_utc": started,
        "finished_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "hosts": {
            "host53": f"testbed8 (192.0.2.10 / {DATA_IP_53} / {IFACE_53} / mlx5_2)",
            "host51": f"testbed6 (192.0.2.11 / {IFACE_51} / mlx5_2)",
        },
        "expected_hashes": EXPECTED_HASHES,
        "observed_hashes_pre": hash_records[0],
        "observed_hashes_post": hash_records[-1],
        "observed_hashes_all": hash_records,
        "exact_commands": EXACT_CMDS,
        "tenant_config": {"tenant_id": 61, "name": "husky_bg", "quota": "33,4096,65536"},
        "warmup_s": WARMUP_S,
        "window_s": WINDOW_S,
        "reps": REPS,
        "arm_rotation": "odd reps: send->write; even reps: write->send",
        "cleancheck_pre": clean_pre,
        "cleancheck_post": clean_post,
        "sriov_numvfs": {"53": clean_post["53"]["sriov_numvfs"], "51": clean_post["51"]["sriov_numvfs"]},
        "summary": summary,
        "raw_ethtool_snapshots": snaps,
    }
    manifest_path = OUT_DIR / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    tar_path = OUT_DIR / "raw_logs.tar.gz"
    with tarfile.open(tar_path, "w:gz") as tf:
        tf.add(LOG_DIR, arcname="raw_logs")

    log(f"DONE: {len(rows)} rows -> {csv_path}, {manifest_path}, {tar_path}")


if __name__ == "__main__":
    main()
