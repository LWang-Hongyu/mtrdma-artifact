import csv
import json
from pathlib import Path
import random
import re
import shlex
import statistics
import struct
import subprocess as sp
import sys
import time

from exp1 import Agent, BUILD, HASHES, PEER, ROOT

ARMS = ['A1_shared_reg300', 'A2_shared_dereg300', 'A3_dual_fg_unpaced', 'A4_perproc_reg']
FIELDS = ('block arm port seed pace_rate_used cg_ok debt_wait_ms debt_rem_ms prefill_ok '
          'prefill_fail all_bg_prog_pre arr_mr peak_mr arr_inflight arr_pending_destroy '
          'arr_mem_used fg_ok fg_fail fg_censored fg_complete fg_elapsed_ms fg_dur_ms '
          'bg_pairs_pre bg_pairs_1s bg_pairs_30s bg_rate_30s bg_pairs_overlap bg_min_30s '
          'bg_max_30s bg_reg_fail_30s bg_dereg_fail_30s vict_pre_med vict_1s_med '
          'vict_30s_med vict_30s_min vict_ov_med so_sha256 cleanup_ok').split()
CG = Path('/sys/fs/cgroup/rdma/mtrdma_eval_exp2')
SOURCE = ROOT / 'exp2_source'


def admin(script, *args):
    auth = ('set -eu; source <(grep -m1 "^PW=" '
            '/opt/mtrdma/sudo.env); printf "%s\\n" "$PW"')
    with sp.Popen(['bash', '-c', auth], stdout=sp.PIPE, close_fds=True) as password:
        sp.run(['sudo', '-S', '-p', '', 'bash', '-ec', script, 'admin', *map(str, args)],
               stdin=password.stdout, check=True, timeout=25, close_fds=True)


def start_daemon(dest, dual):
    conf = dest / 'binding.conf'
    conf.write_text(f'/{CG.name}/bg 1\n/{CG.name}/fg {2 if dual else 1}\n')
    admin(r'''
dst=$1 build=$2 dual=$3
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
if [ "$dual" = 1 ]; then
    "$build/tenant_manager" --create 1 --name ab_bg --quota 100,1600,256
    "$build/tenant_manager" --create 2 --name ab_fg --quota 100,500,256
    truncate -s 64 /dev/shm/mtrdma_pace_2
    chmod 666 /dev/shm/mtrdma_pace_2
else
    "$build/tenant_manager" --create 1 --name ab_shared --quota 100,2200,256
fi
truncate -s 64 /dev/shm/mtrdma_pace_1
chmod 666 /dev/shm/mtrdma_pace_1
''', dest, BUILD, int(dual))
    return conf


def stop_daemon(dest):
    admin(r'''
dst=$1 build=$2
if [ -f "$dst/daemon.pid" ]; then
    read -r pid < "$dst/daemon.pid"
    exe=$(readlink /proc/"$pid"/exe || true)
    if [ "$exe" = "$build/tenant_manager_daemon" ]; then
        kill -TERM "$pid"
        for i in {1..40}; do
            test "$(readlink /proc/"$pid"/exe || true)" != "$exe" && break
            sleep .1
        done
        test "$(readlink /proc/"$pid"/exe || true)" != "$exe"
    else
        test -z "$exe"
    fi
    rm -f /dev/shm/{rdma_intercept_binding_shm_v1,rdma_intercept_shm_v4,rdma_intercept_tenant_shm_v5,mtrdma_tenant_policy_v1,mtrdma_pace_1,mtrdma_pace_2}
fi
''', dest, BUILD)


def wait_debt():
    entered = time.monotonic_ns()
    with Path('/dev/shm/mtrdma_pace_1').open('rb') as slot:
        while True:
            slot.seek(0)
            after = time.monotonic_ns()
            debt = max(0, struct.unpack('<Q', slot.read(8))[0] - after)
            if debt == 0 or after - entered >= 15e9:
                return (after - entered) * 1e-6, debt * 1e-6
            time.sleep(0.02)


def parse(dest, block, arm, port, seed, rate, debt, warm, arrival, stop):
    def result(name, pattern):
        output = (dest / name).read_text(errors='replace')
        matches = re.search(pattern, output)
        assert matches, str(dest / name)
        return matches.groups()

    ok, fail, censored, complete, elapsed, duration, _, fg_end = result(
        'fg.log', r'ok=(\d+) fail=(\d+) censored=(\d+) complete=(\d+) '
        r'elapsed_from_barrier_ms=([\d.]+) batch_dur_ms=([\d.]+) start_ns=(\d+) end_ns=(\d+)')
    attempted = int(ok) + int(fail)
    assert attempted <= 500 and (int(censored) or attempted == 500)
    fg_end = int(fg_end)
    bg_rows = [
        list(map(int, result(f'bg_{index}.log', r'prefill_ok=(\d+) prefill_fail=(\d+) .* '
                            r'pairs_pre=(\d+) pairs_1s=(\d+) pairs_30s=(\d+) '
                            r'pairs_overlap=(\d+) reg_fail_pre=(\d+) reg_fail_30s=(\d+) '
                            r'dereg_fail_pre=(\d+) dereg_fail_30s=(\d+)')))
        for index in range(8)]
    prefill, prefill_fail, pre, one, pairs, overlap, _, reg_fail, _, dereg_fail = [
        sum(column) for column in zip(*bg_rows)]
    assert prefill == 1600 and prefill_fail == 0
    with (dest / 'sampler.log').open() as stream:
        samples = list(csv.DictReader(stream))
    before = [row for row in samples if int(row['mono_ns']) <= arrival]
    within = [row for row in samples if arrival <= int(row['mono_ns']) <= stop]
    assert before and within
    previous = before[-1]
    def mr(row):
        return int(row['mr_count']) + int(row.get('mr_count_t2') or 0)

    bandwidth = []
    for line in (dest / 'victim.log').read_text().splitlines():
        match = re.match(r'^(\d+)\s+65536\s+\d+\s+[\d.]+\s+([\d.]+)', line)
        if match:
            bandwidth.append((int(match[1]), float(match[2])))

    def slice_bw(start, end):
        return [value for when, value in bandwidth if start <= when < end]

    med = lambda values: statistics.median(values) if values else 'NA'
    post = slice_bw(arrival, stop)
    assert len(post) >= 2, post
    values = [
        block, arm, port, seed, rate, 1, *debt, prefill, prefill_fail,
        int(all(row[2] > 0 for row in bg_rows)), mr(previous),
        max(mr(previous), *(mr(row) for row in within)),
        previous['inflight_mr'], previous['pending_destroy_mr'], previous['mem_used'],
        ok, fail, censored, complete, elapsed, duration, pre, one, pairs, pairs / 30.0,
        overlap, min(row[4] for row in bg_rows), max(row[4] for row in bg_rows),
        reg_fail, dereg_fail, med(slice_bw(warm, arrival)),
        med(slice_bw(arrival, arrival + 10**9)), med(post), min(post),
        med(slice_bw(arrival, fg_end)), HASHES['librdma_intercept.so'], 1,
    ]
    assert len(values) == len(FIELDS)
    return dict(zip(FIELDS, values))


def run(stage):
    host = Agent()
    folder = ROOT / stage
    folder.mkdir()
    print('build .53', host.verify(), flush=True)
    sp.run(PEER + [f'mkdir -p {ROOT} && mkdir {folder}'], check=True, timeout=15)
    peer = sp.Popen(PEER + [f'python3 -u {ROOT}/exp2_source/exp1.py agent'],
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

    def trial(block, arm, port, seed):
        dest = folder / f'{block:02d}_{arm}'
        dest.mkdir()
        sync = dest / 'sync'
        sync.mkdir()
        dual = arm == ARMS[2]
        local_rate = arm == ARMS[3]
        pacing = 'dereg' if arm == ARMS[1] else 'reg'
        args = ['ib_write_bw', '-d', 'mlx5_2', '-x', '3', '-R', '-s', '65536',
                '-q', '1', '-p', str(port), '-F', '--report_gbits']
        try:
            assert not Path('/tmp/mtrdma_register.sock').exists()
            conf = start_daemon(dest, dual)
            remote('start', str(dest), {'victim-server': args})
            time.sleep(0.8)
            host.start(dest, {'victim': ['python3', str(SOURCE / 'exp2.py'), 'stamp',
                                        'taskset', '-c', '19', *args, '-D', '1',
                                        '--run_infinitely', '192.168.11.6']})
            time.sleep(4)
            sampler = ['taskset', '-c', '21', str(folder / 'shm_mr_sampler_ab'), '-t', '1']
            host.start(dest, {'sampler': sampler + (['-u', '2'] if dual else []) + ['-i', '20']})

            def worker(fg, cpu, executable, extra):
                group = CG / ('fg' if fg else 'bg')
                env = ['env', f'MTRDMA_BINDING_CONFIG={conf}',
                       f'LD_PRELOAD={BUILD}/librdma_intercept.so', 'RDMA_INTERCEPT_ENABLE=1',
                       'RDMA_INTERCEPT_FASTPATH=1', 'RDMA_INTERCEPT_LOG_FILE_PATH=/dev/stderr',
                       f'RDMA_TENANT_ID={2 if fg and dual else 1}']
                if not local_rate and not (fg and dual):
                    env += [f'RDMA_INTERCEPT_PACE_MODE={pacing}', 'RDMA_INTERCEPT_PACE_OPS=300']
                return ['bash', '-ec', f'echo $$ > {group}/cgroup.procs; exec "$@"', 'worker',
                        'taskset', '-c', str(cpu), *env, str(folder / executable), '-d', 'mlx5_2',
                        '-S', str(sync), '-s', '65536', *extra]

            host.start(dest, {
                f'bg_{i}': worker(False, cpu, 'a_bg_worker',
                                  ['-w', str(i), '-n', '200'] + (['-L', '37.5'] if local_rate else []))
                for i, cpu in enumerate(range(1, 16, 2))
            })
            host.start(dest, {'fg': worker(True, 17, 'a_fg_worker',
                                           ['-E', str(dest / 'fg_events.csv'), '-n', '500', '-W', '30'])})
            deadline = time.monotonic() + 30
            ready = [sync / f'bg_{i}.ready' for i in range(8)] + [sync / 'fg.ready']
            while not all(path.is_file() for path in ready):
                assert time.monotonic() < deadline, [str(path) for path in ready if not path.exists()]
                time.sleep(.1)
            for path in ready[:-1]:
                assert 'prefill_ok=200 prefill_fail=0' in path.read_text(), path.read_text()
            for key in [*(f'bg_{i}' for i in range(8)), 'fg']:
                group = CG / ('fg' if key == 'fg' else 'bg')
                assert str(host.jobs[key][0].pid) in (group / 'cgroup.procs').read_text().split()
            debt = wait_debt()

            def mark(name):
                value = time.monotonic_ns()
                (sync / name).write_text(f'{value}\n')
                return value

            warm = mark('go_warmup')
            time.sleep(5)
            arrival = mark('go_fg')
            time.sleep(30)
            stop = mark('stop')
            for key in [*(f'bg_{i}' for i in range(8)), 'fg']:
                assert host.jobs[key][0].wait(timeout=15) == 0, key
            assert host.jobs['victim'][0].poll() is None
            assert host.jobs['sampler'][0].poll() is None
            (dest / 'meta.json').write_text(json.dumps(dict(
                block=block, arm=arm, port=port, seed=seed, debt=debt,
                warm=warm, arrival=arrival, stop=stop)))
        finally:
            try:
                host.stop()
            finally:
                try:
                    remote('stop')
                finally:
                    try:
                        stop_daemon(dest)
                    finally:
                        clean(dest.name)
        return parse(dest, block, arm, port, seed, 37.5 if local_rate else 300,
                     debt, warm, arrival, stop)

    owned_cgroup = False
    try:
        print('build .51', remote('verify'), flush=True)
        clean('preflight')
        assert not CG.exists() and not Path('/tmp/mtrdma_register.sock').exists()
        admin('mkdir "$1"', CG)
        owned_cgroup = True
        admin('mkdir "$1/bg" "$1/fg"; chown why "$1/bg/cgroup.procs" "$1/fg/cgroup.procs"', CG)
        for name, flags in {
            'a_bg_worker': ['-pthread', '-libverbs'],
            'a_fg_worker': ['-pthread', '-libverbs'],
            'shm_mr_sampler_ab': ['-I/opt/mtrdma/src/shm', '-lrt'],
        }.items():
            sp.run(['gcc', '-O2', '-Wall', str(SOURCE / f'{name}.c'), *flags,
                    '-o', str(folder / name)], check=True)
        count = 1 if 'pilot' in stage else 5
        with (folder / 'results.csv').open('x', newline='') as output:
            writer = csv.DictWriter(output, FIELDS)
            writer.writeheader()
            for block in range(1, count + 1):
                seed = 20261227 + block
                for index, arm in enumerate(random.Random(seed).sample(ARMS, len(ARMS))):
                    print('TRIAL', block, arm, flush=True)
                    row = trial(block, arm, 23400 + block * 10 + index, seed)
                    writer.writerow(row)
                    output.flush()
                    print('RESULT', json.dumps(row), flush=True)
    finally:
        try:
            if owned_cgroup:
                try:
                    admin('for dir in "$1/bg" "$1/fg" "$1"; do if [ -d "$dir" ]; then rmdir "$dir"; fi; done', CG)
                finally:
                    clean('batch_end')
        finally:
            peer.stdin.close()
            peer.wait(timeout=10)


if __name__ == '__main__':
    if sys.argv[1] == 'stamp':
        with sp.Popen(['stdbuf', '-oL', '-eL', *sys.argv[2:]],
                      stdout=sp.PIPE, stderr=sp.STDOUT, text=True) as job:
            for line in job.stdout:
                print(time.monotonic_ns(), line.rstrip(), flush=True)
        sys.exit(job.returncode)
    run(sys.argv[1])
