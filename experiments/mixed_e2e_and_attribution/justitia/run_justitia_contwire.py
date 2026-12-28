#!/usr/bin/env python3
"""
Stage C Targeted Re-Run: E-J2 Continuous-Wire n=5 (NO -D 1)
Matches D:\MTRDMA\scratch\hpdc_phase1_20261225\C.py / formal.log:16-19 verbatim.
Persists raw ethtool -S ens8f1 counter snapshots (rx_bytes_phy, rx_prio0_bytes,
tx_bytes_phy, monotonic t_w/t_z) into BOTH CSV and manifest JSON.
Preserves prior ej1_formal_n5.csv and ej2_formal_n5.csv untouched.
"""
import base64
import csv
import fcntl
import hashlib
import json
import os
import pathlib
import re
import shlex
import signal
import statistics
import subprocess as sp
import sys
import threading
import time

JDIR = pathlib.Path("/opt/mtrdma/justitia_eval_20261225")
JLIB = str(JDIR / "libjustitia_client.so")
PACER_BIN = str(JDIR / "rdma_pacer" / "pacer")
B53 = "/opt/mtrdma/build"
B51 = "/opt/mtrdma/deploy_final_20261220"
IP53 = "192.168.11.8"
IP51 = "192.168.11.6"
PEER_SSH = "rdmauser@192.0.2.11"
DEV = "mlx5_2"
IFACE = "ens8f1"
OUT = JDIR / "ej2_contwire_20261225"
LOGDIR = OUT / "logs"

EXPECTED_FROZEN = {
    "librdma_intercept.so": "ceda4efadfaf6a39959fb44c6be45f2cfff440810145246e07d39f00b482b56d",
    "libdlsym_hook.so": "a35cbccf4a0fb69fffdfd07d63eb01fde052f12716d519367e3181f59fb93883",
    "tenant_manager": "f02854a5c6af019d6c3e184540f7748a5eda1bfc15185c8ed159254b8d711cf0",
    "tenant_manager_daemon": "cb7720409c7f0608fa0acb99a9e3f2c808f3c1df1d1465f5a09cbe3e35a04983",
}

PW = sp.check_output(
    ["bash", "-c", "source <(grep -m1 '^PW=' /opt/mtrdma/sudo.env); printf '%s' \"$PW\""],
    text=True,
)

AGENT_CODE = r"""
import fcntl, json, os, pathlib, re, signal, subprocess as sp, sys, threading, time

_lock = open('/tmp/mtrdma_exp.lock', 'a')
fcntl.flock(_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
_procs = {}
_lines = {}
_pacer_proc = None
_pacer_logf = None
_mu = threading.Lock()

def _pump(k, p):
    for x in p.stdout:
        with _mu:
            _lines[k].append((time.monotonic(), x.strip()))

def _clean():
    ps = sp.check_output(['ps', '-eo', 'stat=,comm='], text=True)
    pat = re.compile(r'^(ib_.*_(bw|lat)|tenant_manager_.*|attacker_churn|exp3_asym_churn|norm_reg|mr_churn|pacer|shm_mr_sampler|working_set|brpc-client)$')
    active = [x.strip() for x in ps.splitlines() if x.strip() and not x.strip().startswith('Z') and pat.fullmatch(x.split()[1])]
    shm = [x for x in os.listdir('/dev/shm') if x.startswith(('mtrdma_', 'rdma_intercept_', 'rdma-fairness'))]
    sock = [x for x in os.listdir(os.path.expanduser('~')) if x.endswith('_rdma_socket')]
    return {'active': active, 'shm': shm, 'sock': sock}

def _stop_procs():
    for k, p in list(_procs.items()):
        if p.poll() is None:
            try:
                os.killpg(p.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
    for k, p in list(_procs.items()):
        try:
            p.wait(timeout=3)
        except sp.TimeoutExpired:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            p.wait()
    _procs.clear()

def _stop_pacer():
    global _pacer_proc, _pacer_logf
    if _pacer_proc is not None:
        if _pacer_proc.poll() is None:
            try:
                os.killpg(_pacer_proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            _pacer_proc.wait()
        _pacer_proc = None
    if _pacer_logf is not None:
        try:
            _pacer_logf.close()
        except Exception:
            pass
        _pacer_logf = None
    sp.call(['pkill', '-9', '-x', 'pacer'], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    if os.path.exists('/dev/shm/rdma-fairness'):
        os.unlink('/dev/shm/rdma-fairness')
    for f in os.listdir(os.path.expanduser('~')):
        if f.endswith('_rdma_socket'):
            try:
                os.unlink(os.path.join(os.path.expanduser('~'), f))
            except FileNotFoundError:
                pass
    return True

def _start_pacer(is_client, server_ip, log_path):
    global _pacer_proc, _pacer_logf
    _stop_pacer()
    time.sleep(0.25)
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    _pacer_logf = open(log_path, 'w')
    env = os.environ.copy()
    env['IB_DEV_IDX'] = '2'
    argv = ['taskset', '-c', '35,37,39', 'stdbuf', '-oL', '-eL',
            '/opt/mtrdma/justitia_eval_20261225/rdma_pacer/pacer',
            str(is_client), server_ip, '1', '3']
    _pacer_proc = sp.Popen(
        argv, stdin=sp.DEVNULL, stdout=_pacer_logf, stderr=sp.STDOUT,
        env=env, close_fds=True, start_new_session=True,
    )
    time.sleep(0.6 if is_client == 0 else 1.2)
    alive = (_pacer_proc.poll() is None)
    has_shm = os.path.exists('/dev/shm/rdma-fairness')
    socks = [f for f in os.listdir(os.path.expanduser('~')) if f.endswith('_rdma_socket')]
    return {'alive': alive, 'pid': _pacer_proc.pid, 'has_shm': has_shm, 'socks': socks,
            'rc': _pacer_proc.poll()}

def _pacer_alive():
    return (_pacer_proc is not None) and (_pacer_proc.poll() is None)

def agent_run(cmd, args=None):
    if cmd == 'clean':
        return _clean()
    if cmd == 'stop':
        _stop_procs()
        return _clean()
    if cmd == 'stop_pacer':
        _stop_pacer()
        return True
    if cmd == 'start_pacer':
        return _start_pacer(*args)
    if cmd == 'pacer_alive':
        return _pacer_alive()
    if cmd == 'mark':
        return time.monotonic()
    if cmd == 'start':
        for k, spec in args.items():
            with _mu:
                _lines[k] = []
            argv = spec['argv'] if isinstance(spec, dict) else spec
            env = None
            if isinstance(spec, dict) and spec.get('env'):
                env = os.environ.copy()
                env.update(spec['env'])
            p = sp.Popen(
                ['timeout', '-k', '2', '95', 'stdbuf', '-oL', '-eL'] + argv,
                stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.STDOUT,
                text=True, env=env, close_fds=True, start_new_session=True,
            )
            _procs[k] = p
            threading.Thread(target=_pump, args=(k, p), daemon=True).start()
        return True
    if cmd == 'data':
        a, b = args
        out = {}
        for k, p in _procs.items():
            with _mu:
                rows = list(_lines.get(k, []))
            vals_all = []
            vals_win = []
            for t, x in rows:
                m = re.match(r'^(512|65536)\s+\d+\s+[\d.]+\s+([\d.]+)', x)
                if m:
                    v = float(m.group(2))
                    vals_all.append(v)
                    if a <= t <= b:
                        vals_win.append(v)
            joined = any('[JUSTITIA] joined pacer' in x for _, x in rows)
            failed_log = any('Failed to open log file' in x for _, x in rows)
            qp_denied_err = any(re.search(r'create.*QP.*(Operation not permitted|Permission denied)', x, re.I) for _, x in rows)
            errs = [x for _, x in rows if re.search(r'fail|error|timed out|unable|cannot|denied|not permitted', x, re.I)]
            out[k] = {
                'rc': p.poll(),
                'vals_win': vals_win,
                'vals_all': vals_all,
                'joined': joined,
                'failed_log': failed_log,
                'qp_denied_err': qp_denied_err,
                'errs': errs[:4],
                'tail': [x for _, x in rows[-12:]],
                'head': [x for _, x in rows[:8]],
            }
        return out
    raise ValueError(f'unknown cmd {cmd}')
"""

exec(AGENT_CODE)

REMOTE_PROC = sp.Popen(
    [
        "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", PEER_SSH,
        "python3 -u -c 'import base64;exec(base64.b64decode(\"%s\"))'"
        % base64.b64encode((AGENT_CODE + """
try:
    for msg in sys.stdin:
        c, a = json.loads(msg)
        print(json.dumps(agent_run(c, a)), flush=True)
finally:
    _stop_procs()
    _stop_pacer()
""").encode()).decode(),
    ],
    stdin=sp.PIPE, stdout=sp.PIPE, text=True,
)


def rcall(cmd, args=None):
    print(json.dumps([cmd, args]), file=REMOTE_PROC.stdin, flush=True)
    line = REMOTE_PROC.stdout.readline()
    if not line:
        raise RuntimeError(f"remote agent closed on cmd={cmd}")
    return json.loads(line)


def lcall(cmd, args=None):
    return agent_run(cmd, args)


def ssh51_cmd(shell_cmd, stdin_data=None, timeout=30):
    return sp.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", PEER_SSH, shell_cmd],
        input=stdin_data, text=True, stdout=sp.PIPE, stderr=sp.STDOUT, timeout=timeout, check=True,
    ).stdout


def sudo_remote(shell_cmd, timeout=20):
    r = sp.run(
        ["ssh", "-o", "BatchMode=yes", PEER_SSH, "sudo -S -p '' bash -c " + shlex.quote(shell_cmd)],
        input=PW + "\n", text=True, stdout=sp.PIPE, stderr=sp.STDOUT, timeout=timeout,
    )
    if r.returncode != 0:
        raise RuntimeError(f"sudo_remote failed ({r.returncode}): {r.stdout}")
    return r.stdout


def wire_snapshot():
    t0 = time.monotonic()
    s = sp.check_output(["ethtool", "-S", IFACE], text=True)
    t1 = time.monotonic()
    return {
        "t": (t0 + t1) / 2.0,
        "rx_bytes_phy": int(re.search(r"\brx_bytes_phy:\s*(\d+)", s)[1]),
        "rx_prio0_bytes": int(re.search(r"\brx_prio0_bytes:\s*(\d+)", s)[1]),
        "tx_bytes_phy": int(re.search(r"\btx_bytes_phy:\s*(\d+)", s)[1]),
    }


def verify_hashes():
    files53 = [
        f"{B53}/librdma_intercept.so",
        f"{B53}/libdlsym_hook.so",
        f"{B53}/tenant_manager",
        f"{B53}/tenant_manager_daemon",
        JLIB,
        PACER_BIN,
    ]
    files51 = [
        f"{B51}/librdma_intercept.so",
        f"{B51}/libdlsym_hook.so",
        f"{B51}/tenant_manager",
        f"{B51}/tenant_manager_daemon",
        JLIB,
        PACER_BIN,
    ]
    out53 = sp.check_output(["sha256sum"] + files53, text=True).strip()
    out51 = ssh51_cmd("sha256sum " + " ".join(shlex.quote(x) for x in files51)).strip()

    def check(raw, tag):
        m = {}
        for line in raw.splitlines():
            h, p = line.split(None, 1)
            m[os.path.basename(p)] = h
        for k, exp in EXPECTED_FROZEN.items():
            assert m.get(k) == exp, f"{tag} hash mismatch for {k}: got {m.get(k)} != {exp}"
        return m

    m53 = check(out53, "testbed8_53")
    m51 = check(out51, "testbed6_51")
    assert m53["libjustitia_client.so"] == m51["libjustitia_client.so"]
    assert m53["pacer"] == m51["pacer"]
    return {"raw_53": out53.splitlines(), "raw_51": out51.splitlines(), "map_53": m53, "map_51": m51}


def dual_cleancheck(label):
    l = lcall("clean")
    r = rcall("clean")
    sriov = pathlib.Path("/sys/class/net/ens8f1/device/sriov_numvfs").read_text().strip()
    print(f"CLEANCHECK[{label}] .53={l} .51={r} sriov53={sriov}", flush=True)
    assert l["active"] == [] and l["shm"] == [] and l["sock"] == [], f".53 dirty: {l}"
    assert r["active"] == [] and r["shm"] == [] and r["sock"] == [], f".51 dirty: {r}"
    assert sriov == "0", f"sriov_numvfs changed: {sriov}"
    return {"testbed8_53": l, "testbed6_51": r, "sriov_numvfs": sriov}


def restart_pacers_tx51(tag):
    lcall("stop_pacer")
    rcall("stop_pacer")
    time.sleep(0.3)
    rx = lcall("start_pacer", [0, IP53, str(LOGDIR / f"{tag}_pacer53_rx.log")])
    assert rx["alive"], f"RX pacer on .53 failed: {rx}"
    tx = rcall("start_pacer", [1, IP53, str(JDIR / "ej2_contwire_20261225" / "logs" / f"{tag}_pacer51_tx.log")])
    assert tx["alive"] and tx["has_shm"] and tx["socks"], f"TX pacer on .51 failed: {tx}"
    time.sleep(0.6)
    assert lcall("pacer_alive") and rcall("pacer_alive"), f"pacer died immediately in {tag}"


def mtrdma_setup_remote():
    d = "/tmp/justitia_ej2_cw_mtr"
    cg = "/sys/fs/cgroup/rdma/justitia_ej2_cw_bg"
    cg_arr = "/sys/fs/cgroup/rdma/justitia_ej2_cw_arr"
    cmd = f"""set -eu
mkdir -p -m 755 "{d}"
mkdir -p "{cg}" "{cg_arr}"
chown why "{cg}/cgroup.procs" "{cg_arr}/cgroup.procs"
printf '/justitia_ej2_cw_bg 61\\n/justitia_ej2_cw_arr 62\\n' > "{d}/binding.conf"
export MTRDMA_BINDING_CONFIG="{d}/binding.conf"
setsid "{B51}/tenant_manager_daemon" </dev/null >"{d}/daemon51.log" 2>&1 9>&- &
echo $! > "{d}/pid"
sleep 1.2
kill -0 "$(head -1 "{d}/pid")"
"{B51}/tenant_manager" --create 61 --name ej2bg --quota 33,500,65536
"{B51}/tenant_manager" --create 62 --name ej2arr --quota 2,500,65536
truncate -s 64 /dev/shm/mtrdma_pace_61
chmod 666 /dev/shm/mtrdma_pace_61
"""
    return sudo_remote(cmd)


def mtrdma_status_remote(tid):
    d = "/tmp/justitia_ej2_cw_mtr"
    return sudo_remote(f"MTRDMA_BINDING_CONFIG={d}/binding.conf {B51}/tenant_manager --status {tid}")


def mtrdma_teardown_remote(tag):
    d = "/tmp/justitia_ej2_cw_mtr"
    cg = "/sys/fs/cgroup/rdma/justitia_ej2_cw_bg"
    cg_arr = "/sys/fs/cgroup/rdma/justitia_ej2_cw_arr"
    try:
        ssh51_cmd(f"cp {d}/daemon51.log {LOGDIR}/{tag}_daemon51.log 2>/dev/null || true")
    except Exception:
        pass
    cmd = f"""set -u
pids=$(pgrep -f '[t]enant_manager_daemon' || true)
if [ -n "$pids" ]; then kill -TERM $pids 2>/dev/null || true; sleep 0.8; fi
pids=$(pgrep -f '[t]enant_manager_daemon' || true)
if [ -n "$pids" ]; then kill -9 $pids 2>/dev/null || true; sleep 0.3; fi
rm -f /dev/shm/rdma_intercept_* /dev/shm/mtrdma_*
rmdir "{cg}" "{cg_arr}" 2>/dev/null || true
rm -rf "{d}"
"""
    sudo_remote(cmd)


def ensure_ej2_bins():
    root = "/opt/mtrdma/justitia_eval_20261225/ej2_bins"
    out = ssh51_cmd(f"ls -la {root}/exp3_asym_churn {root}/norm_reg && sha256sum {root}/exp3_asym_churn {root}/norm_reg")
    print("EJ2_BINS_VERIFIED:\n" + out.strip(), flush=True)
    return root, out.strip().splitlines()


def write_log(path, info):
    with open(path, "w") as f:
        f.write(f"rc={info['rc']} joined={info['joined']} failed_log={info['failed_log']} qp_denied_err={info['qp_denied_err']}\n")
        for x in info["head"]:
            f.write("H: " + x + "\n")
        for x in info["vals_win"]:
            f.write(f"W: {x}\n")
        for x in info["vals_all"]:
            f.write(f"A: {x}\n")
        for x in info["tail"]:
            f.write("T: " + x + "\n")


def run_ej2_trial(rep, arm, ej2_root, hashes):
    tag = f"ej2cw_r{rep}_{arm}"
    mt = (arm == "ej2_jm_tput")
    d = "/tmp/justitia_ej2_cw_mtr"
    cg = "/sys/fs/cgroup/rdma/justitia_ej2_cw_bg"
    cg_arr = "/sys/fs/cgroup/rdma/justitia_ej2_cw_arr"

    dual_cleancheck(f"{tag}_pre")
    ssh51_cmd(f"cd {ej2_root} && rm -f go ready.*")
    restart_pacers_tx51(tag)
    try:
        if mt:
            mtrdma_setup_remote()

        def wrap_bg(argv, paced=False):
            if not mt:
                return {"argv": argv, "env": {"LD_PRELOAD": JLIB}}
            pace = "RDMA_INTERCEPT_PACE_MODE=dereg RDMA_INTERCEPT_PACE_OPS=300 " if paced else ""
            return [
                "bash", "-ec",
                f'echo $$ > {cg}/cgroup.procs; exec env '
                f'MTRDMA_BINDING_CONFIG={d}/binding.conf '
                f'LD_PRELOAD={JLIB}:{B51}/librdma_intercept.so:{B51}/libdlsym_hook.so '
                f'RDMA_INTERCEPT_LOG_FILE_PATH=/dev/stderr '
                f'RDMA_INTERCEPT_ENABLE=1 RDMA_INTERCEPT_ENABLE_QP_CONTROL=1 RDMA_INTERCEPT_ENABLE_MR_CONTROL=1 '
                f'RDMA_TENANT_ID=61 RDMA_INTERCEPT_FASTPATH=1 {pace}"$@"',
                "job",
            ] + argv

        def wrap_arr(argv):
            if not mt:
                return {"argv": argv, "env": {"LD_PRELOAD": JLIB}}
            return [
                "bash", "-ec",
                f'echo $$ > {cg_arr}/cgroup.procs; exec env '
                f'MTRDMA_BINDING_CONFIG={d}/binding.conf '
                f'LD_PRELOAD={JLIB}:{B51}/librdma_intercept.so:{B51}/libdlsym_hook.so '
                f'RDMA_INTERCEPT_LOG_FILE_PATH=/dev/stderr '
                f'RDMA_INTERCEPT_ENABLE=1 RDMA_INTERCEPT_ENABLE_QP_CONTROL=1 RDMA_INTERCEPT_ENABLE_MR_CONTROL=1 '
                f'RDMA_TENANT_ID=62 RDMA_INTERCEPT_FASTPATH=1 "$@"',
                "job",
            ] + argv

        # Exact C.py / formal.log:16-19 victim command (NO -D 1 -> continuous streaming!)
        lcall("start", {
            "3001": ["ib_write_bw", "-d", DEV, "-x", "3", "-s", "65536", "-q", "1", "-p", "3001",
                     "--run_infinitely", "--report_gbits", "-R", "-F", "--tos", "105", "--use_old_post_send"]
        })
        time.sleep(0.8)
        rcall("start", {
            "3001": {
                "argv": ["taskset", "-c", "0", "ib_write_bw", "-d", DEV, "-x", "3", "-s", "65536",
                         "-l", "128", "-n", "128", "-q", "1", "-p", "3001",
                         "--run_infinitely", "--report_gbits", "-R", "-F", "--tos", "105",
                         "--use_old_post_send", IP53],
                "env": {"LD_PRELOAD": JLIB, "JUSTITIA_FLOW_TYPE": "2"},
            }
        })
        time.sleep(3.0)

        # Exact C.py / suite.py reverse READ servers on .53 (NO -D 1!)
        lcall("start", {
            str(i): ["ib_read_bw", "-d", DEV, "-x", "3", "-s", "512", "-q", "32", "-p", str(i),
                     "--run_infinitely", "--report_gbits", "-R", "-F", "--tos", "105", "--use_old_post_send"]
            for i in range(4001, 4017)
        })
        time.sleep(1.0)

        def read_argv(p):
            return ["ib_read_bw", "-d", DEV, "-x", "3", "-s", "512", "-l", "1", "-n", "5", "-q", "32",
                    "-p", str(p), "--run_infinitely", "--report_gbits", "-R", "-F", "--tos", "105",
                    "--use_old_post_send", IP53]

        # Launch 4001 first (2s head start)
        rcall("start", {"4001": wrap_bg(read_argv(4001), paced=False)})
        time.sleep(2.0)
        if mt:
            st_pre = mtrdma_status_remote(61)
            assert re.search(r"QP:\s+33 / 33", st_pre), f"F8 pre failed in {tag}: {st_pre}"

        rcall("start", {str(i): wrap_bg(read_argv(i), paced=False) for i in range(4002, 4017)})
        time.sleep(6.0)
        if mt:
            st_mid = mtrdma_status_remote(61)
            assert re.search(r"QP:\s+33 / 33", st_mid), f"F8 mid failed in {tag}: {st_mid}"

        # Barrier-synced exp3_asym_churn (4 KiB, -n 125 -T 12)
        rcall("start", {
            f"m{j}": wrap_bg([f"{ej2_root}/exp3_asym_churn", "-d", DEV, "-n", "125", "-T", "12"], paced=True)
            for j in range(8)
        })
        ssh51_cmd(
            f"cd {ej2_root}; for i in $(seq 1 200); do "
            f"if [ $(ls ready.* 2>/dev/null | wc -l) -eq 8 ]; then touch go; exit 0; fi; "
            f"sleep 0.02; done; exit 92"
        )
        a = rcall("mark")
        w = wire_snapshot()
        time.sleep(0.5)
        rcall("start", {"n": wrap_arr([f"{ej2_root}/norm_reg", "-d", DEV, "-n", "500", "-s", "65536", "-w", "1"])})
        arr_off = rcall("mark") - a
        time.sleep(max(0.0, 12.0 - (time.monotonic() - w["t"])))
        z = wire_snapshot()
        b = rcall("mark")
        time.sleep(2.0)

        p53_ok = lcall("pacer_alive")
        p51_ok = rcall("pacer_alive")
        assert p53_ok and p51_ok, f"HARD ABORT F9: pacer died in {tag} (53={p53_ok}, 51={p51_ok})"

        status61 = status62 = ""
        if mt:
            status61 = mtrdma_status_remote(61)
            status62 = mtrdma_status_remote(62)
            (LOGDIR / f"{tag}_status61.log").write_text(status61)
            (LOGDIR / f"{tag}_status62.log").write_text(status62)
            assert re.search(r"QP:\s+33 / 33", status61), f"F8 post failed in {tag}: {status61}"

        data = rcall("data", [a, b])
        write_log(LOGDIR / f"{tag}_victim.log", data["3001"])
        write_log(LOGDIR / f"{tag}_norm.log", data["n"])
        write_log(LOGDIR / f"{tag}_r4001.log", data["4001"])
        write_log(LOGDIR / f"{tag}_r4002.log", data["4002"])

        def check_res(k, pat):
            info = data[k]
            assert not info["failed_log"], f"Failed to open log file in {tag} {k}"
            txt = " ".join(info["head"] + info["tail"])
            m = re.search(pat, txt)
            assert info["rc"] == 0 and m, f"{tag} {k} bad result rc={info['rc']} tail={info['tail'][-3:]}"
            return m

        mn = check_res("n", r"NORMAL_REG ok=(\d+) fail=(\d+) total_ms=([\d.]+)")
        arr_ok, arr_fail, arr_ms = int(mn[1]), int(mn[2]), float(mn[3])
        assert arr_ok + arr_fail == 500, f"F3 failed in {tag}: ok={arr_ok} fail={arr_fail}"

        pairs = 0
        reg_fail_tot = 0
        for j in range(8):
            write_log(LOGDIR / f"{tag}_m{j}.log", data[f"m{j}"])
            mm = check_res(f"m{j}", r"EXP3 reg_ok=(\d+) reg_fail=(\d+) dereg_ok=(\d+) elapsed_s=([\d.]+)")
            r_ok, r_fail, d_ok, el = int(mm[1]), int(mm[2]), int(mm[3]), float(mm[4])
            assert r_ok == d_ok and el >= 12.0, f"F4 failed in {tag} m{j}: {mm.groups()}"
            pairs += d_ok
            reg_fail_tot += r_fail
        assert pairs > 0, f"zero MR pairs in {tag}"

        vic = data["3001"]
        assert vic["joined"], f"HARD ABORT F9: victim did not join Justitia in {tag}"
        assert not vic["failed_log"], f"Failed to open log file in {tag} victim"
        assert len(vic["vals_win"]) >= 2, f"Too few in-window victim samples in {tag}: {vic['vals_win']}"

        allowed = {"4001"} if mt else {str(i) for i in range(4001, 4017)}
        read_admitted = 0
        read_denied = 0
        for i in range(4001, 4017):
            k = str(i)
            ri = data[k]
            assert not ri["failed_log"], f"Failed to open log file in {tag} {k}"
            if k in allowed:
                assert ri["vals_win"] and min(ri["vals_win"]) > 0, f"{tag} admitted {k} has no in-window BW (all={ri['vals_all']})"
                assert ri["joined"], f"HARD ABORT F9: admitted READ {k} did not join Justitia in {tag}"
                read_admitted += 1
            else:
                reason = " ".join(ri["head"] + ri["errs"] + ri["tail"])
                assert ri["rc"] == 1 and not ri["vals_all"] and ri.get("qp_denied_err"), (
                    f"{tag} blocked READ {k} unexpected: rc={ri['rc']} qp_denied_err={ri.get('qp_denied_err')} reason={reason[-250:]}"
                )
                read_denied += 1

        exp_adm = 1 if mt else 16
        assert read_admitted == exp_adm, f"F5 failed in {tag}: read_admitted={read_admitted} != {exp_adm}"

        dt = z["t"] - w["t"]
        rx_g = (z["rx_bytes_phy"] - w["rx_bytes_phy"]) * 8e-9 / dt
        rx_p0_g = (z["rx_prio0_bytes"] - w["rx_prio0_bytes"]) * 8e-9 / dt
        tx_g = (z["tx_bytes_phy"] - w["tx_bytes_phy"]) * 8e-9 / dt
        vic_mean = statistics.mean(vic["vals_win"])
        vic_med = statistics.median(vic["vals_win"])

        if mt:
            assert rx_g > vic_mean, f"Continuous-wire check failed in {tag}: rx_phy_gbps={rx_g:.3f} <= victim_gbps={vic_mean:.3f}"

        mr_reg_t1 = ""
        if mt:
            mmr = re.search(r"Total MR Registrations:\s*(\d+)", status61)
            mr_reg_t1 = int(mmr.group(1)) if mmr else ""

        row = {
            "rep": rep,
            "arm": arm,
            "victim_gbps": round(vic_mean, 3),
            "victim_median_gbps": round(vic_med, 3),
            "victim_samples": len(vic["vals_win"]),
            "rx_phy_gbps": round(rx_g, 3),
            "rx_prio0_gbps": round(rx_p0_g, 3),
            "tx_phy_gbps": round(tx_g, 3),
            "wire_dt_s": round(dt, 4),
            "t_w": round(w["t"], 6),
            "t_z": round(z["t"], 6),
            "rx_bytes_phy_start": w["rx_bytes_phy"],
            "rx_bytes_phy_end": z["rx_bytes_phy"],
            "rx_prio0_bytes_start": w["rx_prio0_bytes"],
            "rx_prio0_bytes_end": z["rx_prio0_bytes"],
            "tx_bytes_phy_start": w["tx_bytes_phy"],
            "tx_bytes_phy_end": z["tx_bytes_phy"],
            "read_admitted": read_admitted,
            "read_denied": read_denied,
            "mr_churn_pairs": pairs,
            "mr_reg_fail": reg_fail_tot,
            "ledger_mr_regs_t1": mr_reg_t1,
            "arrival_ok": arr_ok,
            "arrival_fail": arr_fail,
            "arrival_ms": round(arr_ms, 3),
            "arrival_offset_s": round(arr_off, 3),
            "pacer53_alive": int(p53_ok),
            "pacer51_alive": int(p51_ok),
            "so_sha256": hashes["map_51"]["librdma_intercept.so"],
            "justitia_sha256": hashes["map_51"]["libjustitia_client.so"],
        }
        ethtool_snap = {"rep": rep, "arm": arm, "w": w, "z": z}
        print("EJ2CW_ROW " + json.dumps(row), flush=True)
        return row, ethtool_snap
    finally:
        lcall("stop")
        rcall("stop")
        try:
            ssh51_cmd(f"cd {ej2_root} && rm -f go ready.*")
        except Exception:
            pass
        if mt:
            mtrdma_teardown_remote(tag)
        lcall("stop_pacer")
        rcall("stop_pacer")
        dual_cleancheck(f"{tag}_post")


def write_csv(path, rows):
    if not rows:
        return
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


def main():
    LOGDIR.mkdir(parents=True, exist_ok=True)
    ssh51_cmd(f"mkdir -p {LOGDIR}")
    hashes = verify_hashes()
    print("HASHES_VERIFIED_OK", flush=True)
    pre_clean = dual_cleancheck("suite_pre")
    ej2_root, ej2_bin_hashes = ensure_ej2_bins()

    rows = []
    snaps = []
    try:
        arms = ["ej2_justitia_tput", "ej2_jm_tput"]
        for r in range(5):
            order = arms[r % 2:] + arms[:r % 2]
            for arm in order:
                row, snap = run_ej2_trial(r + 1, arm, ej2_root, hashes)
                rows.append(row)
                snaps.append(snap)
                write_csv(OUT / "ej2_formal_n5_contwire.csv", rows)
    finally:
        lcall("stop")
        rcall("stop")
        lcall("stop_pacer")
        rcall("stop_pacer")
        post_clean = dual_cleancheck("suite_post")
        manifest = {
            "task_id": "task_5caf8735091b",
            "dispatch_id": "ctx_9b3c9a3ff2ac",
            "stage": "Stage C Targeted Re-Run: E-J2 Continuous-Wire n=5 (NO -D 1)",
            "completed_rows": len(rows),
            "victim_cmd": "ib_write_bw -d mlx5_2 -x 3 -s 65536 -l 128 -n 128 -q 1 -p 3001 --run_infinitely --report_gbits -R -F --tos 105 --use_old_post_send 192.168.11.8",
            "read_cmd": "ib_read_bw -d mlx5_2 -x 3 -s 512 -l 1 -n 5 -q 32 -p 4001..4016 --run_infinitely --report_gbits -R -F --tos 105 --use_old_post_send 192.168.11.8",
            "observed_sha256_53": hashes["raw_53"],
            "observed_sha256_51": hashes["raw_51"],
            "ej2_bin_hashes_51": ej2_bin_hashes,
            "ethtool_snapshots": snaps,
            "cleancheck_pre": pre_clean,
            "cleancheck_post": post_clean,
        }
        (OUT / "ej2_contwire_manifest.json").write_text(json.dumps(manifest, indent=2))
        REMOTE_PROC.stdin.close()
        REMOTE_PROC.wait(timeout=10)
    print("EJ2_CONTWIRE_ALL_DONE", flush=True)


if __name__ == "__main__":
    main()
