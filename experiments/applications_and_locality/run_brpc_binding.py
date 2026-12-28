import concurrent.futures
import csv
import hashlib
import json
import math
from pathlib import Path
import re
import signal
import subprocess as sp
import sys
import time
from urllib.request import urlopen

from exp1 import Agent, BUILD, HASHES, PEER, ROOT
from exp2 import admin

CLIENT = Path('/opt/mtrdma/brpc-client')
SERVER = '/opt/mtrdma/mtrdma-brpc-preflight-kimi-20261125/example-build-clean/server'
DLSYM = BUILD / 'libdlsym_hook.so'
CG = Path('/sys/fs/cgroup/rdma/mtrdma_eval_exp3')
PORTS = {'victim': 49530, 'neighbor': 49630}
FIELDS = ('rep arm qp_cap victim_exit neighbor_exit victim_qps victim_p99_us '
          'neighbor_qps neighbor_p99_us cap_denials neighbor_qp_create_fail_lines '
          'neighbor_rpc_fail_lines neighbor_retry_log_lines retry_count_observable '
          'max_neighbor_connections joint_progress_intervals longest_joint_progress_intervals '
          'victim_max_rts_qps neighbor_max_rts_qps neighbor_used_rdma neighbor_tcp_fallback '
          'so_sha256 cleanup_ok').split()


def cap_start(dest, budget):
    conf = dest / 'binding.conf'
    conf.write_text(f'/{CG.name} 1\n')
    admin(r'''
dst=$1 build=$2 qp=$3
export MTRDMA_BINDING_CONFIG="$dst/binding.conf"
nohup "$build/tenant_manager_daemon" 9>&- </dev/null >"$dst/daemon.log" 2>&1 &
pid=$!
echo "$pid" > "$dst/daemon.pid"
for i in {1..30}; do
    test "$(readlink /proc/"$pid"/exe || true)" = "$build/tenant_manager_daemon" &&
    test -S /tmp/mtrdma_register.sock && break
    sleep .1
done
test "$(readlink /proc/"$pid"/exe)" = "$build/tenant_manager_daemon"
test -S /tmp/mtrdma_register.sock
"$build/tenant_manager" --create 1 --name brpc_neighbor --quota "$qp,1000,65536"
''', dest, BUILD, budget)
    return conf


def client(role, config=None):
    neighbor = role == 'neighbor'
    command = ['taskset', '-c', '14-17' if neighbor else '21', str(CLIENT),
               '-servers=192.0.2.11:48300', f'-dummy_port={PORTS[role]}', '-use_rdma=true',
               '-rdma_device=mlx5_2', '-connection_type=pooled' if neighbor else '-connection_type=single',
               f'-thread_num={4 if neighbor else 1}', f'-queue_depth={32 if neighbor else 1}',
               '-attachment_size=64', f'-test_seconds={19 if neighbor else 14}',
               f'-expected_qps={8000 if neighbor else 20000}', '-rpc_timeout_ms=2000',
               '-rdma_prepared_qp_cnt=2']
    env = ['env', 'LD_LIBRARY_PATH=/opt/mtrdma/libs']
    if config is None:
        return env + command
    return ['bash', '-ec', f'echo $$ > {CG}/cgroup.procs; exec "$@"', 'neighbor', *env,
            f'MTRDMA_BINDING_CONFIG={config}', f'LD_PRELOAD={DLSYM}:{BUILD}/librdma_intercept.so',
            'RDMA_INTERCEPT_ENABLE=1', 'RDMA_INTERCEPT_ENABLE_QP_CONTROL=1',
            'RDMA_INTERCEPT_ENABLE_MR_CONTROL=1', 'RDMA_INTERCEPT_MAX_SEND_WR_LIMIT=16384',
            'RDMA_INTERCEPT_MAX_RECV_WR_LIMIT=16384', 'RDMA_INTERCEPT_FASTPATH=1',
            'RDMA_INTERCEPT_LOG_FILE_PATH=/dev/stderr', 'RDMA_TENANT_ID=1', *command]


def vars_sample(role):
    started = time.monotonic()
    try:
        with urlopen(f'http://127.0.0.1:{PORTS[role]}/vars?console=1', timeout=.45) as response:
            body = response.read().decode(errors='replace')
        return dict(start=started, end=time.monotonic(), body=body)
    except OSError as error:
        return dict(start=started, end=time.monotonic(), error=str(error))


def parse(rep, budget, dest, intervals, statuses):
    logs = {role: (dest / f'{role}.log').read_text(errors='replace') for role in PORTS}
    daemon_log = (dest / 'daemon.log').read_text(errors='replace') if budget else ''
    neighbor = logs['neighbor']
    denial_records = re.findall(r'^.*\[BUNDLE\] denied tenant=1\b.*$', neighbor, re.M)
    if not denial_records:
        denial_records = re.findall(r'^.*\[BUNDLE\] denied tenant=1\b.*$', daemon_log, re.M)
    permission_qp = re.findall(
        r'^.*(?:create.{0,15}QP|ibv_create_qp).*(?:Permission denied|Operation not permitted).*$',
        neighbor, re.M | re.I)
    denials = max(len(denial_records), len(permission_qp)) if budget else 0

    def metric(role):
        matches = re.findall(r'99th-Latency:\s*([\d.]+).*?QPS:\s*([\d.]+)([kKmM]?)', logs[role])
        if not matches:
            return None, None
        p99, qps, suffix = matches[-1]
        return float(qps) * {'': 1, 'k': 1000, 'm': 1000000}[suffix.lower()], float(p99)

    def value(sample, role, key):
        match = re.search(rf'^{key}\s*:\s*(\d+)\b', sample[role].get('body', ''), re.M)
        return int(match[1]) if match else None

    joint = consecutive = longest = 0
    for first, second in zip(intervals, intervals[1:]):
        values = [(value(first, role, 'client_count'), value(second, role, 'client_count'))
                  for role in PORTS]
        progress = all(a is not None and b is not None and b > a for a, b in values)
        if progress:
            joint += 1
            consecutive += 1
            longest = max(longest, consecutive)
        else:
            consecutive = 0
    max_qps = {role: max((sample[role]['rts_qps'] for sample in intervals), default=0)
               for role in PORTS}
    return dict(zip(FIELDS, [
        rep, f'qp_cap_{budget}' if budget else 'native', budget or '',
        statuses['victim'], statuses['neighbor'], *metric('victim'), *metric('neighbor'),
        denials, len(re.findall(r'Failed? to create QP|Fail to create QP|ibv_create_qp.*failed',
                                neighbor, re.I)),
        neighbor.count('RPC call failed'),
        len(re.findall(r'^.*\bretr(?:y|ied|ying)\b.*$', neighbor, re.M | re.I)), 0,
        max((value(sample, 'neighbor', 'rpc_channel_connection_count') or 0
             for sample in intervals), default=0),
        joint, longest, max_qps['victim'], max_qps['neighbor'],
        int('RDMA: yes' in neighbor and max_qps['neighbor'] > 0),
        int(bool(re.search(r'fall(?:back| back).*TCP|RDMA: no', neighbor, re.I))),
        HASHES['librdma_intercept.so'], 1,
    ]))


def sustainable(row):
    return (row['victim_exit'] == row['neighbor_exit'] == 0 and
            row['longest_joint_progress_intervals'] >= 8 and
            row['max_neighbor_connections'] >= 2 and row['neighbor_used_rdma'] == 1 and
            not row['neighbor_tcp_fallback'] and
            all(row[name] is not None and math.isfinite(row[name]) and row[name] > 0
                for name in ('victim_qps', 'victim_p99_us', 'neighbor_qps', 'neighbor_p99_us')))


def run(stage, formal_cap=None):
    host = Agent()
    folder = ROOT / stage
    folder.mkdir()
    print('build .53', host.verify(), flush=True)
    for file in (CLIENT, DLSYM):
        sp.run(['sha256sum', str(file)], check=True)
    sp.run(PEER + [f'mkdir {folder} && sha256sum {SERVER}'], check=True, timeout=15)
    peer = sp.Popen(PEER + [f'python3 -B -u {ROOT}/exp2_source/exp1.py agent'],
                    stdin=sp.PIPE, stdout=sp.PIPE, text=True, close_fds=True)

    def remote(command, *args):
        print(json.dumps([command, args]), file=peer.stdin, flush=True)
        line = peer.stdout.readline()
        if not line:
            raise RuntimeError(f'Peer agent disconnected before {command}')
        reply = json.loads(line)
        if 'error' in reply:
            raise RuntimeError(reply['error'])
        return reply['value']

    def clean(label):
        states = [host.clean(), remote('clean')]
        with (folder / 'cleanup_status.txt').open('a') as log:
            for machine, (active, shared) in zip(('.53', '.51'), states):
                print(label, machine, f'active={len(active)} shm={len(shared)}', active, shared, file=log)
        assert not any(active or shared for active, shared in states), states

    def trial(rep, budget):
        from exp2 import stop_daemon

        label = f'{rep:02d}_qp{budget}' if budget else f'{rep:02d}_native'
        dest = folder / label
        dest.mkdir()
        print('TRIAL', label, flush=True)
        try:
            config = cap_start(dest, budget) if budget else None
            remote('start', str(dest), {'brpc-server': [
                'taskset', '-c', '10', SERVER, '-port=48300', '-use_rdma=true', '-rdma_device=mlx5_2']})
            deadline = time.monotonic() + 8
            while True:
                try:
                    with urlopen('http://192.0.2.11:48300/vars', timeout=.45):
                        break
                except OSError:
                    if time.monotonic() > deadline:
                        raise RuntimeError('bRPC server failed readiness on .51:48300')
                    time.sleep(.2)
            host.start(dest, {'neighbor': client('neighbor', config)})
            time.sleep(2)
            host.start(dest, {'victim': client('victim')})
            intervals = []
            deadline = time.monotonic() + 25
            with (dest / 'intervals.jsonl').open('x', buffering=1) as log, \
                    concurrent.futures.ThreadPoolExecutor(2) as pool:
                while any(job.poll() is None for job, _ in host.jobs.values()) and time.monotonic() < deadline:
                    start = time.monotonic()
                    sample = dict(zip(PORTS, pool.map(vars_sample, PORTS)))
                    qps = sp.run(['rdma', '-j', 'resource', 'show', 'qp', 'link', 'mlx5_2/1'],
                                 capture_output=True, text=True, timeout=2)
                    sample['qp_snapshot'] = json.loads(qps.stdout) if qps.returncode == 0 else []
                    if qps.returncode:
                        sample['qp_snapshot_error'] = qps.stderr
                    for role in PORTS:
                        pid = host.jobs[role][0].pid
                        sample[role]['rts_qps'] = sum(
                            int(qp.get('pid', -1)) == pid and qp.get('state') == 'RTS'
                            and qp.get('type') == 'RC' for qp in sample['qp_snapshot'])
                    intervals.append(sample)
                    print(json.dumps(sample), file=log)
                    time.sleep(max(0, 1 - (time.monotonic() - start)))
            statuses = {role: job.poll() for role, (job, _) in host.jobs.items()}
            (dest / 'statuses.json').write_text(json.dumps(statuses))
        finally:
            try:
                host.stop()
            finally:
                try:
                    remote('stop')
                finally:
                    try:
                        if budget:
                            stop_daemon(dest)
                    finally:
                        clean(label)
        if any(status is None for status in statuses.values()):
            print(label, 'client timeout; remaining processes were terminated', flush=True)
        return parse(rep, budget, dest, intervals, statuses)

    owned_cgroup = False
    def timeout(*_):
        raise TimeoutError('bRPC experiment time limit reached')

    try:
        print('build .51', remote('verify'), flush=True)
        clean('preflight')
        assert not CG.exists() and not Path('/tmp/mtrdma_register.sock').exists()
        admin('mkdir "$1"', CG)
        owned_cgroup = True
        admin('chown why "$1/cgroup.procs"', CG)
        if formal_cap is None:
            signal.signal(signal.SIGALRM, timeout)
            signal.alarm(510)
        with (folder / 'results.csv').open('x', newline='') as output:
            writer = csv.DictWriter(output, FIELDS)
            writer.writeheader()
            def record(rep, budget):
                row = trial(rep, budget)
                writer.writerow(row)
                output.flush()
                print('RESULT', json.dumps(row), flush=True)
                return row

            if formal_cap is not None:
                for rep in range(1, 6):
                    for budget in ((None, formal_cap) if rep % 2 else (formal_cap, None)):
                        record(rep, budget)
                return
            native = record(1, None)
            decision = {'status': 'native_control_failed'}
            if sustainable(native):
                decision = {'status': 'no_observed_denials'}
                for budget in (4, 2, 1):
                    capped = record(1, budget)
                    if capped['cap_denials']:
                        status = 'sustained' if sustainable(capped) else 'joint_progress_failed'
                        decision = dict(status=status, qp_cap=budget)
                        break
            (folder / 'decision.json').write_text(json.dumps(decision, indent=2) + '\n')
            print('DECISION', json.dumps(decision), flush=True)
    finally:
        signal.alarm(0)
        try:
            if owned_cgroup:
                try:
                    admin('rmdir "$1"', CG)
                finally:
                    clean('batch_end')
        finally:
            peer.stdin.close()
            peer.wait(timeout=10)


if __name__ == '__main__':
    run(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else None)
