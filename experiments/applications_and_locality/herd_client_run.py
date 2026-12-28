#!/usr/bin/env python3
"""herd_client_run.py <prefix>

Wraps one HERD client run. Reads VICT and HPORT from environment.
- stdout (sampled per-op latency, ns, bare integers) -> <prefix>_cli.log
- stderr live-monitored, mirrored                    -> <prefix>_cli_stderr.log
- monotonic milestones                               -> <prefix>_meta.txt
- cumulative-ops snapshots WITH timestamps           -> <prefix>_snap.csv (mono_s,cumops)

Milestones (CLOCK_MONOTONIC):
  t_launch: before spawn
  t_ready : on stderr line "Starting client"
  t_end   : process exit
Snapshots: every stderr line "Client N completed M ops" -> (mono_at_line, M).
"""
import os, re, subprocess, sys, time, threading

prefix = sys.argv[1]
vict = os.environ["VICT"]
hport = os.environ["HPORT"]
binp = os.environ["HERD_BIN"]

pat_start = re.compile(r"Starting client")
pat_ops = re.compile(r"completed (\d+) ops")

t_launch = time.monotonic()
t_ready = None
snapshots = []  # (mono, cumops)

p = subprocess.Popen(
    ["stdbuf", "-oL", binp, "0"],
    stdin=subprocess.PIPE,
    stdout=open(prefix + "_cli.log", "wb"),
    stderr=subprocess.PIPE,
)

def feed():
    try:
        p.stdin.write(f"{vict}\n{hport}\n".encode())
        p.stdin.flush()
    except Exception:
        pass

thr = threading.Thread(target=feed)
thr.start()

errf = open(prefix + "_cli_stderr.log", "wb")
deadline = t_launch + 25.0
for raw in iter(p.stderr.readline, b""):
    now = time.monotonic()
    errf.write(raw)
    errf.flush()
    line = raw.decode(errors="ignore")
    if pat_start.search(line) and t_ready is None:
        t_ready = now
    m = pat_ops.search(line)
    if m:
        snapshots.append((now, int(m.group(1))))
    if time.monotonic() > deadline:
        p.terminate()
        break
t_end = time.monotonic()
errf.close()
try:
    p.wait(timeout=2.0)
except subprocess.TimeoutExpired:
    p.kill()
    p.wait()

with open(prefix + "_meta.txt", "w") as f:
    f.write(f"t_launch={t_launch:.6f}\n")
    f.write("t_ready=%s\n" % (f"{t_ready:.6f}" if t_ready is not None else "NA"))
    f.write(f"t_end={t_end:.6f}\n")
    f.write(f"exit_code={p.returncode}\n")
with open(prefix + "_snap.csv", "w") as f:
    f.write("mono_s,cumops\n")
    for ts, ops in snapshots:
        f.write(f"{ts:.6f},{ops}\n")
