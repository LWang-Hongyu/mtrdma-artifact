import csv
import hashlib
import json
import os
from pathlib import Path
import random
import re
import shlex
import signal
import statistics
import subprocess as sp
import sys
import time

BUILD = Path('/opt/mtrdma/build')
HASHES = {
    'librdma_intercept.so': 'ceda4efadfaf6a39959fb44c6be45f2cfff440810145246e07d39f00b482b56d',
    'tenant_manager_daemon': 'cb7720409c7f0608fa0acb99a9e3f2c808f3c1df1d1465f5a09cbe3e35a04983',
    'tenant_manager': 'f02854a5c6af019d6c3e184540f7748a5eda1bfc15185c8ed159254b8d711cf0',
}
PEER = ['ssh', '-oBatchMode=yes', '-oConnectTimeout=8', 'rdmauser@192.0.2.11']
ROOT = Path('/opt/mtrdma/mtrdma-eval-attribution')
REF = Path('/opt/mtrdma/unified_repro_20261216/q2_fix1_20261221/work')
GROUP = Path('/sys/fs/cgroup/rdma/mtrdma_eval_exp1')
ARRIVAL = GROUP.with_name(GROUP.name + '_arrival')
ARMS = {
    'split_cgroup': None, 'split_qp_only': (33, 0),
    'split_mr_pace_only': (1024, 300), 'mtrdma_full': (33, 300),
}
FIELDS = ['rep', 'arm', 'victim_gbps', 'rx_phy_gbps', 'tx_phy_gbps',
          'qp_admitted_procs', 'mr_churn_pairs', 'arrival_ok', 'arrival_ms',
          'so_sha256', 'cleanup_ok', 'mr_worker_max_elapsed_s',
          'mr_worker_elapsed_s', 'mr_churn_pairs_per_s']


class Agent:
    def __init__(self):
        import fcntl

        with open('/tmp/mtrdma_exp.lock', 'a') as lock:
            os.dup2(lock.fileno(), 9, inheritable=False)
        try:
            fcntl.flock(9, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise RuntimeError('Active lock /tmp/mtrdma_exp.lock') from error
        self.jobs = {}

    def verify(self):
        actual = {name: hashlib.sha256((BUILD / name).read_bytes()).hexdigest()
                  for name in HASHES}
        if actual != HASHES:
            raise RuntimeError(f'Frozen build hash mismatch: {actual}')
        return actual

    def clean(self):
        active = []
        for line in sp.check_output(['ps', '-eo', 'pid=,user=,stat=,comm=,args='],
                                    text=True).splitlines():
            _, _, state, name, *args = line.split(maxsplit=4)
            if state.startswith('I') and args and args[0].startswith('['):
                continue
            if re.match(r'ib_|tenant_manager|exp3_asym_churn|norm_reg|a_bg_worker|'
                        r'a_fg_worker|shm_mr_sampler|brpc', name):
                active.append(line)
            elif name == 'server' and args and '-use_rdma=true' in args[0]:
                active.append(line)
        shared = sorted(p.name for p in Path('/dev/shm').iterdir()
                        if p.name.startswith(('mtrdma_', 'rdma_intercept_')))
        return active, shared

    def start(self, folder, commands):
        Path(folder).mkdir(parents=True, exist_ok=True)
        for key, command in commands.items():
            path = Path(folder) / f'{key}.log'
            with path.open('xb') as log:
                job = sp.Popen(['stdbuf', '-oL', '-eL', *command],
                               stdin=sp.DEVNULL, stdout=log, stderr=sp.STDOUT,
                               start_new_session=True, close_fds=True)
            self.jobs[key] = (job, path)

    def stop(self):
        for job, _ in self.jobs.values():
            if job.poll() is None:
                os.killpg(job.pid, signal.SIGTERM)
        for job, _ in self.jobs.values():
            try:
                job.wait(timeout=3)
            except sp.TimeoutExpired:
                os.killpg(job.pid, signal.SIGKILL)
                job.wait()
        self.jobs.clear()

    def sample(self):
        return {key: path.stat().st_size for key, (_, path) in self.jobs.items()}

    def result(self, start=None, end=None):
        result = {}
        for key, (job, path) in self.jobs.items():
            if start is not None and key != 'victim' and not key.isdigit():
                continue
            with path.open('rb') as log:
                size = path.stat().st_size
                offset = max(0, size - 65536) if start is None else start[key]
                limit = size if end is None else end[key]
                log.seek(offset)
                result[key] = job.poll(), log.read(limit - offset).decode(errors='replace')
        return result


def serve():
    agent = Agent()
    try:
        for line in sys.stdin:
            command, args = json.loads(line)
            try:
                print(json.dumps({'value': getattr(agent, command)(*args)}), flush=True)
            except Exception as error:
                print(json.dumps({'error': repr(error)}), flush=True)
    finally:
        agent.stop()


def run(stage):
    local = Agent()
    folder = ROOT / f'exp1_{stage}'
    folder.mkdir()
    peer = None
    try:
        print('build .53', local.verify(), flush=True)
        sp.run(PEER + [f'mkdir -p {ROOT}'], check=True, timeout=15)
        sp.run(PEER + [f'cat > {folder}_agent.py'], input=Path(__file__).read_bytes(),
               check=True, timeout=15)
        peer = sp.Popen(PEER + [f'python3 -u {folder}_agent.py agent'],
                        stdin=sp.PIPE, stdout=sp.PIPE, text=True, close_fds=True)

        def remote(command, *args):
            print(json.dumps([command, args]), file=peer.stdin, flush=True)
            line = peer.stdout.readline()
            if not line:
                raise RuntimeError(f'Peer agent disconnected before {command}')
            message = json.loads(line)
            if 'error' in message:
                raise RuntimeError(f'Peer {command}: {message["error"]}')
            return message['value']

        def clean(when):
            states = [local.clean(), remote('clean')]
            with (folder / 'cleanup_status.txt').open('a') as log:
                for host, (active, shared) in zip(('.53', '.51'), states):
                    print(when, host, f'active={len(active)} shm={len(shared)}',
                          active, shared, file=log)
            if any(active or shared for active, shared in states):
                raise RuntimeError(f'{when} dirty hosts: {states}')

        print('build .51', remote('verify'), flush=True)
        clean('preflight')
        prepare = r'''
set -eu
mkdir -p "$1"
src=$2
cp "$src/norm_reg" "$1/norm_reg"
cd "$1"
python3 - "$src/exp3_asym_churn.c" <<'PY'
from pathlib import Path
import sys
src = Path(sys.argv[1]).read_text()
point = 'double t0 = now_s();'
assert src.count(point) == 1
barrier = r"""
    char ready[64];
    snprintf(ready, sizeof(ready), "ready.%d", getpid());
    FILE *flag = fopen(ready, "w");
    if (!flag) return 90;
    fclose(flag);
    for (int i=0; access("go", F_OK); i++) {
        if (i>10000) return 91;
        usleep(1000);
    }
"""
Path('sync.c').write_text(src.replace(point, barrier + point))
PY
gcc -O2 sync.c -o exp3_asym_churn -libverbs
sha256sum "$src/norm_reg" norm_reg "$src/exp3_asym_churn.c" sync.c exp3_asym_churn
'''
        reference = folder / 'reference'
        sp.run(PEER + [f'mkdir {folder} {reference}'], check=True, timeout=15)
        for name in ('norm_reg', 'exp3_asym_churn.c'):
            data = (REF / name).read_bytes()
            sp.run(PEER + [f'cat > {reference}/{name} && chmod 700 {reference}/{name}'],
                   input=data, check=True, timeout=15)
            copied = sp.check_output(PEER + [f'sha256sum {reference}/{name}'], text=True)
            assert copied.split()[0] == hashlib.sha256(data).hexdigest(), copied
        sp.run(PEER + [f'bash -s -- {folder}/bin {reference}'], input=prepare,
               text=True, check=True, timeout=30)

        def admin(script, *args):
            # Use the testbed's existing sudo credential without logging it.
            auth = ('set -eu; source <(grep -m1 "^PW=" '
                    '/opt/mtrdma/sudo.env); '
                    'printf "%s\\n" "$PW"')
            with sp.Popen(['bash', '-c', auth], stdout=sp.PIPE, close_fds=True) as password:
                command = shlex.join(['sudo', '-S', '-p', '', 'bash', '-ec', script,
                                      'admin', *map(str, args)])
                result = sp.run(PEER + [command], stdin=password.stdout, text=True,
                                stdout=sp.PIPE, stderr=sp.STDOUT, timeout=25)
            print(result.stdout, end='', flush=True)
            result.check_returncode()
            return result.stdout

        def counter():
            start = time.monotonic()
            output = sp.check_output(['ethtool', '-S', 'ens8f1'], text=True)
            now = (start + time.monotonic()) / 2
            return now, *(int(re.search(rf'\b{key}:\s*(\d+)', output)[1])
                          for key in ('rx_bytes_phy', 'tx_bytes_phy'))

        def trial(rep, arm):
            tag = f'{rep:02d}_{arm}'
            dest = folder / tag
            dest.mkdir()
            peer_dest = folder / tag
            mode = ARMS[arm]
            owned = False
            outcome = {}
            try:
                # Guard against stale cgroups, sockets, or PIDs before claiming this trial.
                sp.run(PEER + [f'test ! -e {GROUP} && test ! -e {ARRIVAL} && '
                               'test ! -e /tmp/mtrdma_register.sock && '
                               f'mkdir {peer_dest}'], check=True, timeout=12)
                owned = True
                admin(SETUP, GROUP, ARRIVAL, peer_dest, BUILD,
                      *(mode if mode is not None else ('kernel', 0)))
                def wrap(command, arrival=False):
                    group = ARRIVAL if arrival else GROUP
                    env = {}
                    if mode is not None:
                        env = dict(MTRDMA_BINDING_CONFIG=f'{peer_dest}/binding.conf',
                                   LD_PRELOAD=str(BUILD / 'librdma_intercept.so'),
                                   RDMA_INTERCEPT_LOG_FILE_PATH='/dev/stderr',
                                   RDMA_INTERCEPT_ENABLE='1', RDMA_INTERCEPT_FASTPATH='1',
                                   RDMA_INTERCEPT_ENABLE_MR_CONTROL='1',
                                   RDMA_TENANT_ID='62' if arrival else '61')
                        if not arrival:
                            env.update(RDMA_INTERCEPT_PACE_MODE='dereg',
                                       RDMA_INTERCEPT_PACE_OPS=str(mode[1]))
                    return ['bash', '-ec', f'echo $$ > {group}/cgroup.procs; '
                            f'cd {peer_dest}; exec env "$@"', 'job',
                            *(f'{key}={value}' for key, value in env.items()), *command]

                local.start(dest, {'victim': bandwidth(3001, False)})
                time.sleep(1)
                remote('start', str(peer_dest), {'victim': bandwidth(3001, True)})
                time.sleep(3)
                ports = range(4001, 4017)
                local.start(dest, {str(port): bandwidth(port, False) for port in ports})
                time.sleep(1)
                for start, end in ([(4001, 4002), (4002, 4017)]
                                   if mode and mode[0] == 33 else [(4001, 4017)]):
                    remote('start', str(peer_dest),
                           {str(port): wrap(bandwidth(port, True)) for port in range(start, end)})
                    if end == 4002:
                        time.sleep(2)
                        status = admin('exec "$1/tenant_manager" --status 61', BUILD)
                        assert re.search(r'QP:\s+33 / 33\b', status), status
                time.sleep(6)
                churn = [str(folder / 'bin/exp3_asym_churn'), '-d', 'mlx5_2',
                         '-n', '125', '-T', '12']
                remote('start', str(peer_dest), {f'mr{i}': wrap(churn) for i in range(8)})
                remote('start', str(peer_dest), {'arrival': wrap([
                    'bash', '-ec', 'for i in {1..500}; do if test -f go; then '
                    'sleep .5; exec "$@"; fi; sleep .001; done; exit 91', 'arrival',
                    str(folder / 'bin/norm_reg'), '-d', 'mlx5_2', '-n', '500',
                    '-s', '65536', '-w', '1'], True)})
                begin_logs = remote('sample')
                sp.run(PEER + [f'cd {peer_dest}; for i in {{1..150}}; do '
                               'set -- ready.*; if [ "$#" = 8 ]; then touch go; exit; fi; '
                               'sleep .02; done; exit 92'], check=True, timeout=10)
                released = time.monotonic()
                start = counter()
                time.sleep(max(0, 12 - (time.monotonic() - released)))
                finish = counter()
                end_logs = remote('sample')
                window = remote('result', begin_logs, end_logs)
                time.sleep(2)
                raw = remote('result')
                (dest / 'parser_inputs.json').write_text(json.dumps(dict(
                    start=start, finish=finish, begin_offsets=begin_logs, end_offsets=end_logs,
                    return_codes={key: value[0] for key, value in raw.items()},
                )))
                outcome = parse(rep, arm, window, raw, start, finish)
            finally:
                try:
                    local.stop()
                finally:
                    try:
                        remote('stop')
                    finally:
                        try:
                            if owned:
                                admin(TEARDOWN, GROUP, ARRIVAL, peer_dest, BUILD)
                        finally:
                            clean(tag)
            return dict(outcome, cleanup_ok=1)

        trials = [
            (rep + 1, arm) for rep in range(5)
            for arm in random.Random(20261227 + rep).sample(list(ARMS), len(ARMS))
        ]
        if stage.startswith('pilot'):
            trials = [(1, arm) for arm in ARMS]
        elif stage == 'formal_resume':
            assert trials[-1] == (5, 'mtrdma_full')
            trials = trials[-1:]
        try:
            with (folder / 'results.csv').open('x', newline='') as output:
                writer = csv.DictWriter(output, FIELDS)
                writer.writeheader()
                for rep, arm in trials:
                    print(f'TRIAL {rep} {arm}', flush=True)
                    row = trial(rep, arm)
                    writer.writerow(row)
                    output.flush()
                    print('RESULT', json.dumps(row), flush=True)
        finally:
            clean('batch_end')
    finally:
        if peer is not None:
            peer.stdin.close()
            peer.wait(timeout=10)


def bandwidth(port, client):
    victim = port == 3001
    args = ['ib_write_bw' if victim else 'ib_read_bw', '-d', 'mlx5_2', '-x', '3',
            '-s', '65536' if victim else '512']
    if client:
        args += ['-l', '128' if victim else '1', '-n', '128' if victim else '5']
    args += ['-q', '1' if victim else '32', '-p', str(port), '--run_infinitely',
             '--report_gbits', '-R', '-F', '--tos', '105']
    if client:
        args.append('192.168.11.8')
    return args


def parse(rep, arm, window, raw, start, finish):
    def match(key, pattern):
        rc, log = raw[key]
        match = re.search(pattern, log)
        assert rc == 0 and match and 'Failed to open log file' not in log, (key, rc)
        return match.groups()

    ok, failed, arrival_ms = match('arrival', r'NORMAL_REG ok=(\d+) fail=(\d+) total_ms=([\d.]+)')
    assert int(ok) + int(failed) == 500
    pairs, times = [], []
    for i in range(8):
        reg, _, dereg, elapsed = match(f'mr{i}', r'EXP3 reg_ok=(\d+) reg_fail=(\d+) '
                                                r'dereg_ok=(\d+) elapsed_s=([\d.]+)')
        assert reg == dereg and float(elapsed) >= 12, (i, reg, dereg, elapsed)
        pairs.append(int(dereg))
        times.append(float(elapsed))
    def samples(key):
        return [float(line.split()[3]) for line in window[key][1].splitlines()
                if re.match(r'^\s*(512|65536)\s+\d+\s+[\d.]+\s+[\d.]+', line)]

    victim = samples('victim')
    assert len(victim) >= 2 and min(victim) > 0 and raw['victim'][0] is None, (
        'victim', victim, raw['victim'][0])
    admitted = 0
    for port in map(str, range(4001, 4017)):
        values = samples(port)
        rc, log = raw[port]
        if values:
            assert rc is None, (port, rc)
            admitted += 1
        else:
            assert rc == 1 and re.search(r'create.*QP.*(Operation not permitted|Permission denied)',
                                         log, re.I), (port, rc)
    assert admitted == (1 if arm in ('split_qp_only', 'mtrdma_full') else 16), admitted
    elapsed = finish[0] - start[0]
    return dict(rep=rep, arm=arm, victim_gbps=statistics.mean(victim),
                rx_phy_gbps=(finish[1]-start[1])*8e-9/elapsed,
                tx_phy_gbps=(finish[2]-start[2])*8e-9/elapsed,
                qp_admitted_procs=admitted, mr_churn_pairs=sum(pairs), arrival_ok=int(ok),
                arrival_ms=float(arrival_ms), so_sha256=HASHES['librdma_intercept.so'],
                mr_worker_max_elapsed_s=max(times), mr_worker_elapsed_s=json.dumps(times),
                mr_churn_pairs_per_s=sum(pairs)/max(times))


SETUP = r'''
set -eu
bg=$1 arrival=$2 dst=$3 build=$4 qp=$5 pace=$6
mkdir "$bg" "$arrival"
chown why "$bg/cgroup.procs" "$arrival/cgroup.procs"
if [ "$qp" = kernel ]; then
    echo 'mlx5_2 hca_handle=max hca_object=1200' > "$bg/rdma.max"
    echo 'mlx5_2 hca_handle=max hca_object=505' > "$arrival/rdma.max"
    grep mlx5_2 "$bg/rdma.max" "$arrival/rdma.max"
    exit
fi
export MTRDMA_BINDING_CONFIG="$dst/binding.conf"
printf '/%s 61\n/%s 62\n' "${bg##*/}" "${arrival##*/}" > "$MTRDMA_BINDING_CONFIG"
nohup "$build/tenant_manager_daemon" </dev/null >"$dst/daemon.log" 2>&1 9>&- &
pid=$!
echo "$pid" > "$dst/daemon.pid"
for i in {1..30}; do
    test "$(readlink /proc/"$pid"/exe || true)" = "$build/tenant_manager_daemon" &&
    test -S /tmp/mtrdma_register.sock && break
    sleep .1
done
test "$(readlink /proc/"$pid"/exe)" = "$build/tenant_manager_daemon"
"$build/tenant_manager" --create 61 --name hpdc_bg --quota "$qp,500,65536"
"$build/tenant_manager" --create 62 --name hpdc_arrival --quota 2,500,65536
if [ "$pace" != 0 ]; then
    truncate -s 64 /dev/shm/mtrdma_pace_61
    chmod 666 /dev/shm/mtrdma_pace_61
fi
'''

TEARDOWN = r'''
set -eu
bg=$1 arrival=$2 dst=$3 build=$4
if [ -f "$dst/daemon.pid" ]; then
    read -r pid < "$dst/daemon.pid"
    if [ "$(readlink /proc/"$pid"/exe || true)" = "$build/tenant_manager_daemon" ]; then
        kill -TERM "$pid"
        for i in {1..30}; do
            test "$(readlink /proc/"$pid"/exe || true)" != "$build/tenant_manager_daemon" && break
            sleep .1
        done
        test "$(readlink /proc/"$pid"/exe || true)" != "$build/tenant_manager_daemon"
    else
        test ! -e /proc/"$pid"/exe
    fi
    rm -f /dev/shm/{rdma_intercept_binding_shm_v1,rdma_intercept_shm_v4,rdma_intercept_tenant_shm_v5,mtrdma_tenant_policy_v1,mtrdma_pace_61,mtrdma_pace_62}
fi
for cg in "$arrival" "$bg"; do
    if [ -d "$cg" ]; then rmdir "$cg"; fi
done
'''

if __name__ == '__main__':
    if sys.argv[1] == 'agent':
        serve()
    else:
        run(sys.argv[1])
