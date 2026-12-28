#!/usr/bin/env python3
"""
Reverse Solo Bandwidth n=5 on .53 (rdma-client) / .51 (rdma-server)
Exact flags matching D:/MTRDMA/scratch/hpdc_phase1_20261225/C.py and formal.log:16-19
Device: mlx5_2 (ens8f1 on .53, ens3f1np1 on .51), GID index 3, --tos 105.

Arms (interleaved by rep r=1..5 with cyclic rotation, 12 s wire window after 6 s warmup):
  1. rev_read_16p_solo : 16 ib_read_bw servers on .53 (ports 4001-4016),
                         16 ib_read_bw clients on .51 (-s 512 -q 32 -l 1 -n 5 --run_infinitely -R -F --tos 105 --report_gbits)
  2. rev_read_1p_solo  :  1 ib_read_bw server on .53 (port 4001),
                          1 ib_read_bw client on .51 (same flags)
  3. rev_write_1p_solo :  1 64 KiB ib_write_bw server on .51 (port 3001),
                          1 ib_write_bw client on .53 (-s 65536 -l 128 -n 128 -q 1 --run_infinitely -R -F --tos 105 --report_gbits)
"""
import base64
import csv
import fcntl
import json
import os
import pathlib
import re
import signal
import statistics
import subprocess as sp
import sys
import threading
import time
from datetime import datetime, timezone

IP53 = "192.168.11.8"
IP51 = "192.168.11.6"
PEER_SSH = "rdmauser@192.0.2.11"
DEV = "mlx5_2"
IFACE53 = "ens8f1"
IFACE51 = "ens3f1np1"
OUT = pathlib.Path("/opt/mtrdma/reverse_solo_20261226")
WINDOW_S = 12.0
WARMUP_S = 6.0
DRAIN_S = 2.0
REPS = 5

AGENT_CODE = r"""
import fcntl, json, os, re, signal, subprocess as sp, sys, threading, time

_lock = open('/tmp/mtrdma_exp.lock', 'a')
fcntl.flock(_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
_procs = {}
_lines = {}
_mu = threading.Lock()

_PROC_PAT = re.compile(
    r'^(ib_.*_(bw|lat)|tenant_manager.*|attacker_churn|exp3_asym_churn|'
    r'norm_reg|mr_churn|pacer|shm_mr_sampler|working_set|brpc-client|'
    r'server|nvmf_tgt|spdk_nvme_perf|daos_server|daos_engine|daos_agent|daos_perf|hg_test_bulk)$'
)

def _pump(k, p):
    for x in p.stdout:
        with _mu:
            _lines[k].append((time.monotonic(), x.strip()))

def _clean(iface):
    ps = sp.check_output(['ps', '-eo', 'stat=,comm='], text=True)
    active = []
    for line in ps.splitlines():
        parts = line.split()
        if len(parts) >= 2 and not parts[0].startswith('Z') and _PROC_PAT.fullmatch(parts[1]):
            active.append(line.strip())
    shm = [x for x in os.listdir('/dev/shm') if x.startswith(('mtrdma_', 'rdma_intercept_', 'rdma-fairness'))]
    sock = [x for x in os.listdir(os.path.expanduser('~')) if x.endswith('_rdma_socket')]
    vf_path = f'/sys/class/net/{iface}/device/sriov_numvfs'
    if os.path.exists(vf_path):
        numvfs = open(vf_path).read().strip()
    else:
        numvfs = 'NA'
    return {'active': active, 'shm': shm, 'sock': sock, 'sriov_numvfs': numvfs}

def _stop():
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

def agent_run(cmd, args=None):
    if cmd == 'clean':
        return _clean(args)
    if cmd == 'stop':
        _stop()
        return _clean(args)
    if cmd == 'mark':
        return time.monotonic()
    if cmd == 'start':
        for k, argv in args.items():
            _lines[k] = []
            p = sp.Popen(
                ['timeout', '-k', '2', '95', 'stdbuf', '-oL', '-eL'] + argv,
                stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.STDOUT,
                text=True, start_new_session=True,
            )
            _procs[k] = p
            threading.Thread(target=_pump, args=(k, p), daemon=True).start()
        return True
    if cmd == 'data':
        a, b = args
        out = {}
        with _mu:
            for k, p in _procs.items():
                rows = list(_lines[k])
                errs = [
                    x for _, x in rows
                    if re.search(r'fail|error|timed out|timeout|unable|cannot', x, re.I)
                    and 'QP Timeout' not in x
                ]
                vals = [
                    float(x.split()[3]) for t, x in rows
                    if a <= t <= b and re.match(r'^(512|65536)\s+\d+\s+[\d.]+\s+[\d.]+', x)
                ]
                all_vals = [
                    (t, float(x.split()[3])) for t, x in rows
                    if re.match(r'^(512|65536)\s+\d+\s+[\d.]+\s+[\d.]+', x)
                ]
                out[k] = {
                    'rc': p.poll(),
                    'vals': vals,
                    'all_vals_count': len(all_vals),
                    'all_vals_tail': all_vals[-4:],
                    'errs': errs[:5],
                    'rows_tail': rows[-6:],
                }
        return out
    raise ValueError(f'unknown cmd: {cmd}')
"""

# Execute agent locally on .53 (acquires /tmp/mtrdma_exp.lock on .53)
exec(AGENT_CODE, globals())

REMOTE_SCRIPT = AGENT_CODE + r"""
try:
    for msg in sys.stdin:
        cmd, args = json.loads(msg)
        print(json.dumps(agent_run(cmd, args)), flush=True)
finally:
    _stop()
"""

b64_remote = base64.b64encode(REMOTE_SCRIPT.encode()).decode()
remote = sp.Popen(
    ['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', PEER_SSH,
     f"python3 -u -c 'import base64;exec(base64.b64decode(\"{b64_remote}\"))'"],
    stdin=sp.PIPE, stdout=sp.PIPE, text=True,
)


def call_51(cmd, args=None):
    remote.stdin.write(json.dumps([cmd, args]) + '\n')
    remote.stdin.flush()
    line = remote.stdout.readline()
    if not line:
        raise RuntimeError('remote agent on .51 closed stdout unexpectedly')
    return json.loads(line)


def cleancheck(label):
    c53 = agent_run('clean', IFACE53)
    c51 = call_51('clean', IFACE51)
    ok = (
        c53['active'] == [] and c53['shm'] == [] and c53['sock'] == [] and c53['sriov_numvfs'] == '0'
        and c51['active'] == [] and c51['shm'] == [] and c51['sock'] == [] and c51['sriov_numvfs'] == '0'
    )
    print(f'CLEANCHECK[{label}] ok={ok} .53={c53} .51={c51}', flush=True)
    if not ok:
        raise RuntimeError(f'cleancheck failed at {label}: .53={c53} .51={c51}')
    return {'53': c53, '51': c51, 'pass': ok}


def wire_53():
    t0 = time.monotonic()
    s = sp.check_output(['ethtool', '-S', IFACE53], text=True)
    t1 = time.monotonic()
    keys = ('rx_bytes_phy', 'rx_prio0_bytes', 'tx_bytes_phy', 'tx_prio0_bytes')
    snap = {'t': (t0 + t1) / 2.0, 't0': t0, 't1': t1}
    for k in keys:
        m = re.search(r'\b' + k + r':\s*(\d+)', s)
        snap[k] = int(m.group(1)) if m else None
    return snap


def read_server_argv(port):
    return ['ib_read_bw', '-d', DEV, '-x', '3', '-s', '512', '-q', '32',
            '-p', str(port), '--run_infinitely', '--report_gbits', '-R', '-F', '--tos', '105']


def read_client_argv(port):
    return ['ib_read_bw', '-d', DEV, '-x', '3', '-s', '512', '-l', '1', '-n', '5', '-q', '32',
            '-p', str(port), '--run_infinitely', '--report_gbits', '-R', '-F', '--tos', '105', IP53]


def write_server_argv(port):
    return ['ib_write_bw', '-d', DEV, '-x', '3', '-s', '65536', '-q', '1',
            '-p', str(port), '--run_infinitely', '--report_gbits', '-R', '-F', '--tos', '105']


def write_client_argv(port):
    return ['ib_write_bw', '-d', DEV, '-x', '3', '-s', '65536', '-l', '128', '-n', '128', '-q', '1',
            '-p', str(port), '--run_infinitely', '--report_gbits', '-R', '-F', '--tos', '105', IP51]


def run_trial(rep, arm):
    cleancheck(f'pre_r{rep}_{arm}')
    try:
        if arm == 'rev_read_16p_solo':
            ports = list(range(4001, 4017))
            srv_jobs = {f'srv_{p}': read_server_argv(p) for p in ports}
            cli_jobs = {f'cli_{p}': read_client_argv(p) for p in ports}
            agent_run('start', srv_jobs)
            time.sleep(1.5)
            call_51('start', cli_jobs)
            cli_side = '51'
            expected_keys = [f'cli_{p}' for p in ports]
        elif arm == 'rev_read_1p_solo':
            ports = [4001]
            agent_run('start', {'srv_4001': read_server_argv(4001)})
            time.sleep(1.5)
            call_51('start', {'cli_4001': read_client_argv(4001)})
            cli_side = '51'
            expected_keys = ['cli_4001']
        elif arm == 'rev_write_1p_solo':
            ports = [3001]
            call_51('start', {'srv_3001': write_server_argv(3001)})
            time.sleep(1.5)
            agent_run('start', {'cli_3001': write_client_argv(3001)})
            cli_side = '53'
            expected_keys = ['cli_3001']
        else:
            raise ValueError(arm)

        time.sleep(WARMUP_S)
        a_cli = call_51('mark') if cli_side == '51' else agent_run('mark')
        w = wire_53()
        time.sleep(max(0.0, WINDOW_S - (time.monotonic() - w['t'])))
        z = wire_53()
        b_cli = call_51('mark') if cli_side == '51' else agent_run('mark')
        time.sleep(DRAIN_S)

        data = call_51('data', [a_cli, b_cli]) if cli_side == '51' else agent_run('data', [a_cli, b_cli])

        dt = z['t'] - w['t']
        tx_phy_gbps = (z['tx_bytes_phy'] - w['tx_bytes_phy']) * 8e-9 / dt
        rx_phy_gbps = (z['rx_bytes_phy'] - w['rx_bytes_phy']) * 8e-9 / dt
        tx_prio0_gbps = (z['tx_prio0_bytes'] - w['tx_prio0_bytes']) * 8e-9 / dt
        rx_prio0_gbps = (z['rx_prio0_bytes'] - w['rx_prio0_bytes']) * 8e-9 / dt

        per_proc_means = {}
        per_proc_samples = {}
        for k in expected_keys:
            d = data[k]
            assert d['rc'] is None, f'{arm} r{rep} {k} exited early rc={d["rc"]} tail={d["rows_tail"]}'
            assert not d['errs'], f'{arm} r{rep} {k} errs={d["errs"]}'
            vals = d['vals']
            if not vals:
                raise RuntimeError(f'{arm} r{rep} {k} no samples in [{a_cli}, {b_cli}] all_tail={d["all_vals_tail"]} rows={d["rows_tail"]}')
            per_proc_means[k] = statistics.mean(vals)
            per_proc_samples[k] = len(vals)

        payload_sum = sum(per_proc_means.values())
        payload_per_proc = statistics.mean(per_proc_means.values())

        row = {
            'arm': arm,
            'rep': rep,
            'n_procs': len(expected_keys),
            'payload_sum_gbps': round(payload_sum, 4),
            'payload_per_proc_gbps': round(payload_per_proc, 4),
            'tx_phy_gbps': round(tx_phy_gbps, 4),
            'rx_phy_gbps': round(rx_phy_gbps, 4),
            'tx_prio0_gbps': round(tx_prio0_gbps, 4),
            'rx_prio0_gbps': round(rx_prio0_gbps, 4),
            'wire_dt_s': round(dt, 6),
            't_w': round(w['t'], 6),
            't_z': round(z['t'], 6),
            'rx_bytes_phy_start': w['rx_bytes_phy'],
            'rx_bytes_phy_end': z['rx_bytes_phy'],
            'rx_prio0_bytes_start': w['rx_prio0_bytes'],
            'rx_prio0_bytes_end': z['rx_prio0_bytes'],
            'tx_bytes_phy_start': w['tx_bytes_phy'],
            'tx_bytes_phy_end': z['tx_bytes_phy'],
            'tx_prio0_bytes_start': w['tx_prio0_bytes'],
            'tx_prio0_bytes_end': z['tx_prio0_bytes'],
            'min_samples_per_proc': min(per_proc_samples.values()),
            'max_samples_per_proc': max(per_proc_samples.values()),
        }
        detail = {
            'row': row,
            'w': w,
            'z': z,
            'a_cli': a_cli,
            'b_cli': b_cli,
            'cli_side': cli_side,
            'per_proc_means_gbps': {k: round(v, 4) for k, v in per_proc_means.items()},
            'per_proc_sample_counts': per_proc_samples,
        }
        print(
            f'TRIAL r{rep} {arm}: payload_sum={row["payload_sum_gbps"]:.3f} '
            f'tx_phy={row["tx_phy_gbps"]:.3f} rx_phy={row["rx_phy_gbps"]:.3f} '
            f'dt={row["wire_dt_s"]:.3f}s samples=[{row["min_samples_per_proc"]},{row["max_samples_per_proc"]}]',
            flush=True,
        )
        return row, detail
    finally:
        agent_run('stop', IFACE53)
        call_51('stop', IFACE51)
        cleancheck(f'post_r{rep}_{arm}')


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    started_at = datetime.now(timezone.utc).isoformat()
    pre_cc = cleancheck('suite_pre')

    arms = ['rev_read_16p_solo', 'rev_read_1p_solo', 'rev_write_1p_solo']
    rows = []
    details = []
    try:
        for r in range(REPS):
            order = arms[r % len(arms):] + arms[:r % len(arms)]
            for arm in order:
                row, detail = run_trial(r + 1, arm)
                rows.append(row)
                details.append(detail)
        post_cc = cleancheck('suite_post')
    finally:
        agent_run('stop', IFACE53)
        try:
            call_51('stop', IFACE51)
        except Exception:
            pass
        try:
            remote.stdin.close()
            remote.wait(timeout=10)
        except Exception:
            remote.kill()

    csv_path = OUT / 'reverse_solo_n5.csv'
    fieldnames = list(rows[0].keys())
    with open(csv_path, 'w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)

    summary = {}
    for arm in arms:
        ar = [x for x in rows if x['arm'] == arm]
        s = {}
        for col in ('payload_sum_gbps', 'payload_per_proc_gbps', 'tx_phy_gbps', 'rx_phy_gbps', 'tx_prio0_gbps', 'rx_prio0_gbps'):
            vals = [x[col] for x in ar]
            s[col] = {
                'n': len(vals),
                'mean': round(statistics.mean(vals), 4),
                'min': round(min(vals), 4),
                'max': round(max(vals), 4),
                'stdev': round(statistics.stdev(vals), 4) if len(vals) > 1 else 0.0,
            }
        summary[arm] = s

    manifest = {
        'experiment': 'reverse_solo_n5',
        'started_at_utc': started_at,
        'finished_at_utc': datetime.now(timezone.utc).isoformat(),
        'hosts': {'host53': 'rdma-client (192.0.2.10 / 192.168.11.8 / ens8f1 / mlx5_2)',
                  'host51': 'rdma-server (192.0.2.11 / 192.168.11.6 / ens3f1np1 / mlx5_2)'},
        'window_s': WINDOW_S,
        'warmup_s': WARMUP_S,
        'drain_s': DRAIN_S,
        'reps': REPS,
        'exact_commands': {
            'rev_read_16p_solo': {
                'server_53_ports_4001_4016': ' '.join(read_server_argv('<port>')),
                'client_51_ports_4001_4016': ' '.join(read_client_argv('<port>')),
            },
            'rev_read_1p_solo': {
                'server_53_port_4001': ' '.join(read_server_argv(4001)),
                'client_51_port_4001': ' '.join(read_client_argv(4001)),
            },
            'rev_write_1p_solo': {
                'server_51_port_3001': ' '.join(write_server_argv(3001)),
                'client_53_port_3001': ' '.join(write_client_argv(3001)),
            },
        },
        'cleancheck_pre': pre_cc,
        'cleancheck_post': post_cc,
        'summary': summary,
        'trials': details,
    }
    manifest_path = OUT / 'manifest.json'
    with open(manifest_path, 'w') as f:
        json.dump(manifest, f, indent=2)

    print('\n=== SUMMARY ===', flush=True)
    for arm in arms:
        s = summary[arm]
        print(
            f"{arm}: payload_sum={s['payload_sum_gbps']['mean']:.2f} [{s['payload_sum_gbps']['min']:.2f}, {s['payload_sum_gbps']['max']:.2f}] | "
            f"tx_phy={s['tx_phy_gbps']['mean']:.2f} [{s['tx_phy_gbps']['min']:.2f}, {s['tx_phy_gbps']['max']:.2f}] | "
            f"rx_phy={s['rx_phy_gbps']['mean']:.2f} [{s['rx_phy_gbps']['min']:.2f}, {s['rx_phy_gbps']['max']:.2f}]",
            flush=True,
        )
    print(f'SAVED {csv_path} and {manifest_path}', flush=True)


if __name__ == '__main__':
    main()
