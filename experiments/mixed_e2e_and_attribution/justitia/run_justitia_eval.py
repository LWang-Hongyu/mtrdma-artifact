#!/usr/bin/env python3
"""
Stage C Formal Execution Script: Justitia + MTRDMA (n=5)
Runs on testbed8 (.53); controls testbed6 (.51) via persistent SSH agent.
Enforces ALL mandatory audit fixes:
  - Clean pacer restart between every single arm/trial (Hydrogen P0)
  - Hard abort gate on pacer liveness and [JUSTITIA] joined (F9)
  - Exact E-J2 parity with C.py (F1, F2, F3, F4, F5, F8, F10)
  - Exact E-J1 parity with gate2_n5
  - Dual-node /tmp/mtrdma_exp.lock, observed SHA-256 capture (F7), mandatory cleancheck (F6)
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
OUT = JDIR / "stage_c_20261225"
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

# ---------- Agent code executed locally on .53 and remotely on .51 ----------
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
    for p in ['/dev/shm/rdma-fairness']:
        if os.path.exists(p):
            os.unlink(p)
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
    if _pacer_proc is None:
        return False
    return _pacer_proc.poll() is None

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
    if cmd == 'wait_keys':
        out = {}
        for k in args:
            p = _procs.get(k)
            if p is not None:
                out[k] = p.wait(timeout=60)
        return out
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


def sudo_local(shell_cmd, timeout=20):
    r = sp.run(
        ["sudo", "-S", "-p", "", "bash", "-c", shell_cmd],
        input=PW + "\n", text=True, stdout=sp.PIPE, stderr=sp.STDOUT, timeout=timeout,
    )
    if r.returncode != 0:
        raise RuntimeError(f"sudo_local failed ({r.returncode}): {r.stdout}")
    return r.stdout


def sudo_remote(shell_cmd, timeout=20):
    r = sp.run(
        ["ssh", "-o", "BatchMode=yes", PEER_SSH, "sudo -S -p '' bash -c " + shlex.quote(shell_cmd)],
        input=PW + "\n", text=True, stdout=sp.PIPE, stderr=sp.STDOUT, timeout=timeout,
    )
    if r.returncode != 0:
        raise RuntimeError(f"sudo_remote failed ({r.returncode}): {r.stdout}")
    return r.stdout


def wire():
    t = time.monotonic()
    s = sp.check_output(["ethtool", "-S", IFACE], text=True)
    return [
        (t + time.monotonic()) / 2.0,
        int(re.search(r"\brx_bytes_phy:\s*(\d+)", s)[1]),
        int(re.search(r"\btx_bytes_phy:\s*(\d+)", s)[1]),
    ]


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


def restart_pacers(tx_on, tag):
    lcall("stop_pacer")
    rcall("stop_pacer")
    time.sleep(0.3)
    if tx_on == "53":
        rx = rcall("start_pacer", [0, IP51, str(LOGDIR / f"{tag}_pacer51_rx.log")])
        assert rx["alive"], f"RX pacer on .51 failed: {rx}"
        tx = lcall("start_pacer", [1, IP51, str(LOGDIR / f"{tag}_pacer53_tx.log")])
        assert tx["alive"] and tx["has_shm"] and tx["socks"], f"TX pacer on .53 failed: {tx}"
    else:
        rx = lcall("start_pacer", [0, IP53, str(LOGDIR / f"{tag}_pacer53_rx.log")])
        assert rx["alive"], f"RX pacer on .53 failed: {rx}"
        tx = rcall("start_pacer", [1, IP53, str(LOGDIR / f"{tag}_pacer51_tx.log")])
        assert tx["alive"] and tx["has_shm"] and tx["socks"], f"TX pacer on .51 failed: {tx}"
    time.sleep(0.6)
    assert lcall("pacer_alive") and rcall("pacer_alive"), f"pacer died immediately after start in {tag}"


def mtrdma_setup_local(tag, quota="100,4096,65536"):
    d = "/tmp/justitia_ej1_mtr"
    cg = "/sys/fs/cgroup/rdma/justitia_ej1_bg"
    cmd = f"""set -eu
mkdir -p -m 755 "{d}"
mkdir -p "{cg}"
chown why "{cg}/cgroup.procs"
echo '/justitia_ej1_bg 61' > "{d}/binding.conf"
export MTRDMA_BINDING_CONFIG="{d}/binding.conf"
setsid "{B53}/tenant_manager_daemon" </dev/null >"{LOGDIR}/{tag}_daemon53.log" 2>&1 9>&- &
echo $! > "{d}/pid"
sleep 1.2
kill -0 "$(head -1 "{d}/pid")"
"{B53}/tenant_manager" --create 61 --name ej1bg --quota {quota}
truncate -s 64 /dev/shm/mtrdma_pace_61
chmod 666 /dev/shm/mtrdma_pace_61
"""
    return sudo_local(cmd)


def mtrdma_teardown_local():
    d = "/tmp/justitia_ej1_mtr"
    cg = "/sys/fs/cgroup/rdma/justitia_ej1_bg"
    cmd = f"""set -u
pids=$(pgrep -f '[t]enant_manager_daemon' || true)
if [ -n "$pids" ]; then kill -TERM $pids 2>/dev/null || true; sleep 0.8; fi
pids=$(pgrep -f '[t]enant_manager_daemon' || true)
if [ -n "$pids" ]; then kill -9 $pids 2>/dev/null || true; sleep 0.3; fi
rm -f /dev/shm/rdma_intercept_* /dev/shm/mtrdma_*
rmdir "{cg}" 2>/dev/null || true
rm -rf "{d}"
"""
    sudo_local(cmd)


def mtrdma_setup_remote(tag):
    d = "/tmp/justitia_ej2_mtr"
    cg = "/sys/fs/cgroup/rdma/justitia_ej2_bg"
    cg_arr = "/sys/fs/cgroup/rdma/justitia_ej2_arr"
    cmd = f"""set -eu
mkdir -p -m 755 "{d}"
mkdir -p "{cg}" "{cg_arr}"
chown why "{cg}/cgroup.procs" "{cg_arr}/cgroup.procs"
printf '/justitia_ej2_bg 61\\n/justitia_ej2_arr 62\\n' > "{d}/binding.conf"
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
    d = "/tmp/justitia_ej2_mtr"
    return sudo_remote(f"MTRDMA_BINDING_CONFIG={d}/binding.conf {B51}/tenant_manager --status {tid}")


def mtrdma_teardown_remote(tag):
    d = "/tmp/justitia_ej2_mtr"
    cg = "/sys/fs/cgroup/rdma/justitia_ej2_bg"
    cg_arr = "/sys/fs/cgroup/rdma/justitia_ej2_arr"
    try:
        ssh51_cmd(f"cp {d}/daemon51.log {JDIR}/stage_c_20261225/logs/{tag}_daemon51.log 2>/dev/null || true")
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


def build_ej2_bins():
    root = "/opt/mtrdma/justitia_eval_20261225/ej2_bins"
    src_candidates = [
        "/opt/mtrdma/unified_repro_20261216/q2_fix1_20261221/work/",
        "/opt/mtrdma/unified_repro_20261216/check_p0_20261217_164656/work/",
        "/opt/mtrdma/unified_repro_20261216/n5_20261216_113001/work/",
    ]
    base = next((p for p in src_candidates if pathlib.Path(p + "exp3_asym_churn.c").exists()), None)
    assert base is not None, "exp3_asym_churn.c not found on .53"
    norm_path = next((p + "norm_reg" for p in src_candidates if pathlib.Path(p + "norm_reg").exists()), None)
    assert norm_path is not None, "norm_reg not found on .53"

    src = pathlib.Path(base + "exp3_asym_churn.c").read_text()
    assert src.count("double t0 = now_s();") == 1, "unexpected exp3_asym_churn.c structure"
    barrier = (
        f'\n    char ready[512];\n'
        f'    snprintf(ready, sizeof(ready), "{root}/ready.%d", getpid());\n'
        f'    FILE *flag = fopen(ready, "w");\n'
        f'    if (!flag) return 90;\n'
        f'    fclose(flag);\n'
        f'    for (int _i = 0; access("{root}/go", F_OK); _i++) {{ if (_i > 10000) return 91; usleep(1000); }}\n'
    )
    patched = src.replace("double t0 = now_s();", barrier + "    double t0 = now_s();")

    ssh51_cmd(f"rm -rf {root} && mkdir -p {root} && mkdir -p {JDIR}/stage_c_20261225/logs")
    norm_raw = pathlib.Path(norm_path).read_bytes()
    sp.run(
        ["ssh", "-o", "BatchMode=yes", PEER_SSH, f"cat > {root}/norm_reg && chmod 700 {root}/norm_reg"],
        input=norm_raw, check=True,
    )
    norm_hash = ssh51_cmd(f"sha256sum {root}/norm_reg").split()[0]
    assert norm_hash == hashlib.sha256(norm_raw).hexdigest()

    compile_out = sp.run(
        ["ssh", "-o", "BatchMode=yes", PEER_SSH,
         f"cd {root} && cat > sync.c && gcc -O2 sync.c -o exp3_asym_churn -libverbs && sha256sum sync.c exp3_asym_churn norm_reg"],
        input=patched.encode(), stdout=sp.PIPE, stderr=sp.STDOUT, check=True,
    ).stdout.decode()
    print("EJ2_BINS:\n" + compile_out.strip(), flush=True)
    return root, compile_out.strip().splitlines()


def write_log(path, info):
    with open(path, "w") as f:
        f.write(f"rc={info['rc']} joined={info['joined']} failed_log={info['failed_log']}\n")
        for x in info["head"]:
            f.write("H: " + x + "\n")
        for x in info["vals_win"]:
            f.write(f"W: {x}\n")
        for x in info["tail"]:
            f.write("T: " + x + "\n")


def run_ej1_trial(rep, arm, port, hashes):
    tag = f"ej1_r{rep}_{arm}"
    use_mtr = (arm == "ej1_jm_d1000_tput")
    do_churn = arm in ("ej1_j_unpaced_tput", "ej1_jm_d1000_tput")
    ftype = "0" if arm == "ej1_j_solo_bw" else "2"
    churn_bin = "/opt/mtrdma/unified_repro_20261216/probeA_20261221/mr_churn"
    d = "/tmp/justitia_ej1_mtr"
    cg = "/sys/fs/cgroup/rdma/justitia_ej1_bg"

    dual_cleancheck(f"{tag}_pre")
    restart_pacers("53", tag)
    try:
        if use_mtr:
            mtrdma_setup_local(tag, "100,4096,65536")

        rcall("start", {
            "v_srv": ["ib_write_bw", "-d", DEV, "-x", "3", "-R", "-s", "65536", "-q", "1",
                      "-p", str(port), "-D", "1", "--run_infinitely", "--report_gbits", "-F", "--use_old_post_send"]
        })
        time.sleep(0.9)
        lcall("start", {
            "v_cli": {
                "argv": ["taskset", "-c", "0", "ib_write_bw", "-d", DEV, "-x", "3", "-R", "-s", "65536",
                         "-q", "1", "-p", str(port), "-D", "1", "--run_infinitely", "--report_gbits",
                         "-F", "--use_old_post_send", IP51],
                "env": {"LD_PRELOAD": JLIB, "JUSTITIA_FLOW_TYPE": ftype},
            }
        })
        time.sleep(3.0)

        a = lcall("mark")
        if do_churn:
            jobs = {}
            for k in range(8):
                core = str(8 + k)
                if use_mtr:
                    argv = [
                        "bash", "-ec",
                        f'echo $$ > {cg}/cgroup.procs; exec env '
                        f'MTRDMA_BINDING_CONFIG={d}/binding.conf '
                        f'LD_PRELOAD={JLIB}:{B53}/librdma_intercept.so:{B53}/libdlsym_hook.so '
                        f'RDMA_INTERCEPT_LOG_FILE_PATH=/dev/stderr '
                        f'RDMA_INTERCEPT_ENABLE=1 RDMA_INTERCEPT_ENABLE_MR_CONTROL=1 '
                        f'RDMA_TENANT_ID=61 RDMA_INTERCEPT_FASTPATH=1 '
                        f'RDMA_INTERCEPT_PACE_MODE=dereg RDMA_INTERCEPT_PACE_OPS=1000 '
                        f'taskset -c {core} {churn_bin} {DEV} 200 4194304 14.0 1',
                    ]
                    jobs[f"w{k+1}"] = argv
                else:
                    jobs[f"w{k+1}"] = {
                        "argv": ["taskset", "-c", core, churn_bin, DEV, "200", "4194304", "14.0", "1"],
                        "env": {"LD_PRELOAD": JLIB},
                    }
            lcall("start", jobs)
            time.sleep(1.0)
            w = wire()
            time.sleep(11.5)
            z = wire()
            b = lcall("mark")
            lcall("wait_keys", [f"w{k+1}" for k in range(8)])
        else:
            time.sleep(1.0)
            w = wire()
            time.sleep(11.5)
            z = wire()
            b = lcall("mark")

        p53_ok = lcall("pacer_alive")
        p51_ok = rcall("pacer_alive")
        assert p53_ok and p51_ok, f"HARD ABORT F9: pacer died in {tag} (53={p53_ok}, 51={p51_ok})"

        status_txt = ""
        if use_mtr:
            status_txt = sudo_local(f"MTRDMA_BINDING_CONFIG={d}/binding.conf {B53}/tenant_manager --status 61")
            (LOGDIR / f"{tag}_status61.log").write_text(status_txt)

        ldata = lcall("data", [a + 1.0, b])
        v = ldata["v_cli"]
        write_log(LOGDIR / f"{tag}_victim.log", v)
        assert v["joined"], f"HARD ABORT F9: victim did not join Justitia in {tag}: {v['head']}"
        assert not v["failed_log"], f"Failed to open log file in {tag} victim"
        assert len(v["vals_win"]) >= 4, f"Too few victim samples in {tag}: {v['vals_win']}"

        tot_ops = 0
        agg_rate = 0.0
        if do_churn:
            for k in range(1, 9):
                wi = ldata[f"w{k}"]
                write_log(LOGDIR / f"{tag}_w{k}.log", wi)
                assert wi["rc"] == 0, f"worker w{k} failed in {tag}: {wi}"
                assert not wi["failed_log"], f"Failed to open log file in {tag} w{k}"
                m = re.search(r"CHURN_DONE ops=(\d+) rate=([0-9.]+) el=([0-9.]+)", " ".join(wi["tail"]))
                assert m, f"missing CHURN_DONE in {tag} w{k}: {wi['tail']}"
                tot_ops += int(m.group(1))
                agg_rate += float(m.group(2))
            if use_mtr:
                assert 900.0 <= agg_rate <= 1100.0, f"unexpected d1000 rate in {tag}: {agg_rate}"

        # Also pull tokens/wait_ns from victim log after stop
        lcall("stop")
        rcall("stop")
        time.sleep(0.2)
        rx_g = (z[1] - w[1]) * 8e-9 / (z[0] - w[0])
        tx_g = (z[2] - w[2]) * 8e-9 / (z[0] - w[0])

        row = {
            "rep": rep,
            "arm": arm,
            "flow_type": ftype,
            "use_mtrdma": int(use_mtr),
            "victim_mean_gbps": round(statistics.mean(v["vals_win"]), 3),
            "victim_median_gbps": round(statistics.median(v["vals_win"]), 3),
            "victim_min_gbps": round(min(v["vals_win"]), 3),
            "victim_max_gbps": round(max(v["vals_win"]), 3),
            "victim_samples": len(v["vals_win"]),
            "rx_phy_gbps": round(rx_g, 3),
            "tx_phy_gbps": round(tx_g, 3),
            "mr_pairs_total": tot_ops,
            "mr_pairs_per_s": round(agg_rate, 1),
            "pacer53_alive": int(p53_ok),
            "pacer51_alive": int(p51_ok),
            "so_sha256": hashes["map_53"]["librdma_intercept.so"],
            "justitia_sha256": hashes["map_53"]["libjustitia_client.so"],
        }
        print("EJ1_ROW " + json.dumps(row), flush=True)
        return row
    finally:
        lcall("stop")
        rcall("stop")
        if use_mtr:
            mtrdma_teardown_local()
        lcall("stop_pacer")
        rcall("stop_pacer")
        dual_cleancheck(f"{tag}_post")


def run_ej2_trial(rep, arm, ej2_root, hashes):
    tag = f"ej2_r{rep}_{arm}"
    mt = (arm == "ej2_jm_tput")
    d = "/tmp/justitia_ej2_mtr"
    cg = "/sys/fs/cgroup/rdma/justitia_ej2_bg"
    cg_arr = "/sys/fs/cgroup/rdma/justitia_ej2_arr"

    dual_cleancheck(f"{tag}_pre")
    ssh51_cmd(f"cd {ej2_root} && rm -f go ready.*")
    restart_pacers("51", tag)
    try:
        if mt:
            mtrdma_setup_remote(tag)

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

        # Launch victim (server on .53, client on .51)
        lcall("start", {
            "3001": ["ib_write_bw", "-d", DEV, "-x", "3", "-s", "65536", "-q", "1", "-p", "3001",
                     "-D", "1", "--run_infinitely", "--report_gbits", "-R", "-F", "--tos", "105", "--use_old_post_send"]
        })
        time.sleep(0.8)
        rcall("start", {
            "3001": {
                "argv": ["taskset", "-c", "0", "ib_write_bw", "-d", DEV, "-x", "3", "-s", "65536",
                         "-l", "128", "-n", "128", "-q", "1", "-p", "3001", "-D", "1",
                         "--run_infinitely", "--report_gbits", "-R", "-F", "--tos", "105",
                         "--use_old_post_send", IP53],
                "env": {"LD_PRELOAD": JLIB, "JUSTITIA_FLOW_TYPE": "2"},
            }
        })
        time.sleep(3.0)

        # Launch 16 reverse READ servers on .53
        lcall("start", {
            str(i): ["ib_read_bw", "-d", DEV, "-x", "3", "-s", "512", "-q", "32", "-p", str(i),
                     "-D", "1", "--run_infinitely", "--report_gbits", "-R", "-F", "--tos", "105", "--use_old_post_send"]
            for i in range(4001, 4017)
        })
        time.sleep(1.0)

        # Launch READ client 4001 FIRST (2s head start, matching C.py/suite.py)
        def read_argv(p):
            return ["ib_read_bw", "-d", DEV, "-x", "3", "-s", "512", "-l", "1", "-n", "5", "-q", "32",
                    "-p", str(p), "-D", "1", "--run_infinitely", "--report_gbits", "-R", "-F", "--tos", "105",
                    "--use_old_post_send", IP53]

        rcall("start", {"4001": wrap_bg(read_argv(4001), paced=False)})
        time.sleep(2.0)
        if mt:
            st_pre = mtrdma_status_remote(61)
            assert re.search(r"QP:\s+33 / 33", st_pre), f"F8 failed (pre) in {tag}: {st_pre}"

        # Launch remaining READ clients 4002..4016
        rcall("start", {str(i): wrap_bg(read_argv(i), paced=False) for i in range(4002, 4017)})
        time.sleep(6.0)
        if mt:
            st_mid = mtrdma_status_remote(61)
            assert re.search(r"QP:\s+33 / 33", st_mid), f"F8 failed (mid) in {tag}: {st_mid}"

        # Launch 8 barrier-synced exp3_asym_churn workers (4 KiB, -n 125 -T 12)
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
        w = wire()
        time.sleep(0.5)
        rcall("start", {"n": wrap_arr([f"{ej2_root}/norm_reg", "-d", DEV, "-n", "500", "-s", "65536", "-w", "1"])})
        arr_off = rcall("mark") - a
        time.sleep(max(0.0, 12.0 - (time.monotonic() - w[0])))
        z = wire()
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
            assert re.search(r"QP:\s+33 / 33", status61), f"F8 failed (post) in {tag}: {status61}"

        data = rcall("data", [a, b])
        # Save victim + representative logs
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

        # Validate victim + READ clients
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
                assert ri["vals_win"] and min(ri["vals_win"]) > 0, f"{tag} admitted {k} has no in-window BW"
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

        rx_g = (z[1] - w[1]) * 8e-9 / (z[0] - w[0])
        tx_g = (z[2] - w[2]) * 8e-9 / (z[0] - w[0])
        mr_reg_t1 = ""
        if mt:
            mmr = re.search(r"Total MR Registrations:\s*(\d+)", status61)
            mr_reg_t1 = int(mmr.group(1)) if mmr else ""

        row = {
            "rep": rep,
            "arm": arm,
            "victim_gbps": round(statistics.mean(vic["vals_win"]), 3),
            "victim_median_gbps": round(statistics.median(vic["vals_win"]), 3),
            "victim_samples": len(vic["vals_win"]),
            "rx_phy_gbps": round(rx_g, 3),
            "tx_phy_gbps": round(tx_g, 3),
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
        print("EJ2_ROW " + json.dumps(row), flush=True)
        return row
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
    hashes = verify_hashes()
    print("HASHES_VERIFIED_OK", flush=True)
    pre_clean = dual_cleancheck("suite_pre")
    ej2_root, ej2_bin_hashes = build_ej2_bins()

    ej1_rows = []
    ej2_rows = []
    only_ej2 = ("--only-ej2" in sys.argv) or ("--finish-ej2" in sys.argv)
    finish_ej2 = ("--finish-ej2" in sys.argv)
    done_ej2 = set()
    if only_ej2 and (OUT / "ej1_formal_n5.csv").exists():
        with open(OUT / "ej1_formal_n5.csv") as f:
            ej1_rows = list(csv.DictReader(f))
        print(f"LOADED_EXISTING_EJ1 rows={len(ej1_rows)}", flush=True)
    if finish_ej2 and (OUT / "ej2_formal_n5.csv").exists():
        with open(OUT / "ej2_formal_n5.csv") as f:
            ej2_rows = list(csv.DictReader(f))
        done_ej2 = {(int(row["rep"]), row["arm"]) for row in ej2_rows}
        print(f"LOADED_EXISTING_EJ2 rows={len(ej2_rows)} keys={sorted(done_ej2)}", flush=True)
    try:
        if not only_ej2:
            ej1_arms = ["ej1_j_solo_tput", "ej1_j_unpaced_tput", "ej1_jm_d1000_tput", "ej1_j_solo_bw"]
            for r in range(5):
                order = ej1_arms[r % len(ej1_arms):] + ej1_arms[:r % len(ej1_arms)]
                for idx, arm in enumerate(order):
                    port = 19800 + r * 10 + idx
                    ej1_rows.append(run_ej1_trial(r + 1, arm, port, hashes))
                    write_csv(OUT / "ej1_formal_n5.csv", ej1_rows)

        ej2_arms = ["ej2_justitia_tput", "ej2_jm_tput"]
        for r in range(5):
            order = ej2_arms[r % len(ej2_arms):] + ej2_arms[:r % len(ej2_arms)]
            for arm in order:
                if (r + 1, arm) in done_ej2:
                    continue
                ej2_rows.append(run_ej2_trial(r + 1, arm, ej2_root, hashes))
                write_csv(OUT / "ej2_formal_n5.csv", ej2_rows)
    finally:
        lcall("stop")
        rcall("stop")
        lcall("stop_pacer")
        rcall("stop_pacer")
        post_clean = dual_cleancheck("suite_post")
        manifest = {
            "task_id": "task_7a84822f088d",
            "dispatch_id": "ctx_291786a188ef",
            "stage": "Stage C Formal (n=5)",
            "completed_ej1_rows": len(ej1_rows),
            "completed_ej2_rows": len(ej2_rows),
            "observed_sha256_53": hashes["raw_53"],
            "observed_sha256_51": hashes["raw_51"],
            "ej2_bin_hashes_51": ej2_bin_hashes,
            "cleancheck_pre": pre_clean,
            "cleancheck_post": post_clean,
        }
        (OUT / "stage_c_manifest.json").write_text(json.dumps(manifest, indent=2))
        REMOTE_PROC.stdin.close()
        REMOTE_PROC.wait(timeout=10)
    print("STAGE_C_ALL_DONE", flush=True)


if __name__ == "__main__":
    main()
