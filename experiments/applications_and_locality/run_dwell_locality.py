#!/usr/bin/env python3
import csv
import os
import random
import re
import subprocess
import sys
import time
import fcntl

LOCK_FD = open("/tmp/mtrdma_exp.lock", "w")
fcntl.flock(LOCK_FD, fcntl.LOCK_EX)

SRC = "/opt/mtrdma/paper_evidence_archive_20261218/exp_06_q5_runtime_locality_dwell/scripts/working-set-shaper-20261206/e2_bw_bench.c"
OUT_DIR = "/opt/mtrdma/hpdc_supp_20261223"
BENCH = os.path.join(OUT_DIR, "e2_bw_bench")
SRV_HOST = "192.0.2.11"
DEV = "mlx5_2"
S51 = ["ssh", "-n", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", f"rdmauser@{SRV_HOST}"]

def run_cmd(cmd, timeout=60):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)

print("Compiling e2_bw_bench on .53...", flush=True)
r = run_cmd(["gcc", "-O2", "-Wall", "-o", BENCH, SRC, "-libverbs", "-lm", "-pthread"])
if r.returncode != 0:
    print(r.stderr, file=sys.stderr)
    sys.exit(1)

print("Copying & compiling e2_bw_bench on .51...", flush=True)
run_cmd(S51 + ["mkdir -p /opt/mtrdma/hpdc_supp_20261223"])
r = run_cmd(["scp", SRC, f"rdmauser@{SRV_HOST}:/opt/mtrdma/hpdc_supp_20261223/e2_bw_bench.c"])
if r.returncode != 0:
    print(r.stderr, file=sys.stderr)
    sys.exit(1)
r = run_cmd(S51 + ["gcc -O2 -Wall -o /opt/mtrdma/hpdc_supp_20261223/e2_bw_bench /opt/mtrdma/hpdc_supp_20261223/e2_bw_bench.c -libverbs -lm -pthread"])
if r.returncode != 0:
    print(r.stderr, file=sys.stderr)
    sys.exit(1)

def start_servers():
    run_cmd(S51 + ["pkill -9 -x e2_bw_bench 2>/dev/null || true"])
    time.sleep(0.5)
    run_cmd(S51 + [
        f"setsid /opt/mtrdma/hpdc_supp_20261223/e2_bw_bench --mode server --dev {DEV} --gid 3 --port 49200 --nqps 1 --size 64 >/tmp/e2s0.log 2>&1 & "
        f"setsid /opt/mtrdma/hpdc_supp_20261223/e2_bw_bench --mode server --dev {DEV} --gid 3 --port 49201 --nqps 512 --size 64 >/tmp/e2s1.log 2>&1 & "
        "sleep 1; pgrep -c -x e2_bw_bench"
    ], timeout=60)
    time.sleep(1.0)

def stop_servers():
    run_cmd(S51 + ["pkill -9 -x e2_bw_bench 2>/dev/null || true"])

def read_cnp():
    base = f"/sys/class/infiniband/{DEV}/ports/1/hw_counters"
    tot = 0
    for fn in ["rp_cnp_handled", "np_cnp_sent"]:
        p = os.path.join(base, fn)
        if os.path.isfile(p):
            try:
                tot += int(open(p).read().strip())
            except Exception:
                pass
    return tot

def parse_kv(line):
    d = {}
    for m in re.finditer(r"(\w+)=([0-9.\-]+)", line):
        k, v = m.group(1), m.group(2)
        d[k] = float(v) if "." in v else int(v)
    return d

def run_arm(arm, dur_s=5):
    c0 = read_cnp()
    nei_proc = None
    if arm["type"] != "solo":
        cmd_nei = [
            BENCH, "--mode", "neighbor", "--dev", DEV, "--gid", "3",
            "--host", SRV_HOST, "--port", "49201",
            "--nqps", "512", "--kactive", str(arm["K"]),
            "--acap", str(arm["A"]), "--batch", str(arm["batch"]),
            "--group", str(arm.get("G", 0)), "--dwell_ms", str(arm.get("dwell_ms", 0.0)),
            "--rate", str(arm["rate"]), "--dur", str(dur_s + 3),
            "--size", "64", "--cpu", "4",
        ]
        nei_proc = subprocess.Popen(cmd_nei, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        ready = False
        t0 = time.time()
        while time.time() - t0 < 60.0:
            line = nei_proc.stdout.readline()
            if not line:
                break
            if "NEIGHBOR_READY" in line:
                ready = True
                break
        if not ready:
            err = nei_proc.stderr.read()
            nei_proc.kill()
            raise RuntimeError(f"Neighbor failed for {arm['name']}: {err}")
        time.sleep(1.0)

    cmd_vic = [
        BENCH, "--mode", "victim", "--dev", DEV, "--gid", "3",
        "--host", SRV_HOST, "--port", "49200",
        "--dur", str(dur_s), "--size", "64", "--cpu", "2",
    ]
    vic_res = subprocess.run(cmd_vic, capture_output=True, text=True, timeout=dur_s + 30)
    vic_kv = {}
    for line in vic_res.stdout.splitlines():
        if line.startswith("VICTIM_RESULT"):
            vic_kv = parse_kv(line)

    nei_kv = {}
    if nei_proc:
        out, err = nei_proc.communicate(timeout=30)
        for line in out.splitlines():
            if line.startswith("NEIGHBOR_RESULT"):
                nei_kv = parse_kv(line)

    c1 = read_cnp()
    return {
        "arm": arm["name"],
        "vic_p50_us": vic_kv.get("p50_us", 0.0),
        "vic_p99_us": vic_kv.get("p99_us", 0.0),
        "vic_p999_us": vic_kv.get("p999_us", 0.0),
        "nei_kops": nei_kv.get("kops", 0.0),
        "BW1ms": nei_kv.get("mean_BW_1ms", 0.0),
        "BW5ms": nei_kv.get("mean_BW_5ms", 0.0),
        "BW20ms": nei_kv.get("mean_BW_20ms", 0.0),
        "BW100ms": nei_kv.get("mean_BW_100ms", 0.0),
        "revisit_us": nei_kv.get("mean_revisit_us", 0.0),
        "cnp_delta": c1 - c0,
    }

arms = [
    {"name": "solo",            "type": "solo"},
    {"name": "b1_K512_plain",   "type": "nei", "K": 512, "A": 4, "batch": 1, "rate": 150.0},
    {"name": "K512_G32_d1ms",   "type": "nei", "K": 512, "A": 4, "batch": 1, "G": 32, "dwell_ms": 1.0,   "rate": 150.0},
    {"name": "K512_G32_d5ms",   "type": "nei", "K": 512, "A": 4, "batch": 1, "G": 32, "dwell_ms": 5.0,   "rate": 150.0},
    {"name": "K512_G32_d20ms",  "type": "nei", "K": 512, "A": 4, "batch": 1, "G": 32, "dwell_ms": 20.0,  "rate": 150.0},
    {"name": "K512_G32_d200ms", "type": "nei", "K": 512, "A": 4, "batch": 1, "G": 32, "dwell_ms": 200.0, "rate": 150.0},
]

out_csv = os.path.join(OUT_DIR, "dwell_n10.csv")
rng = random.Random(20261223)
write_header = True
try:
    start_servers()
    for rep in range(1, 11):
        block = rng.sample(arms, len(arms))
        solo_p99 = None
        rows = []
        for arm in block:
            r = run_arm(arm, dur_s=5)
            r["rep"] = rep
            if arm["type"] == "solo":
                solo_p99 = r["vic_p99_us"]
            rows.append(r)
            time.sleep(0.4)
        for r in rows:
            r["ratio"] = round(r["vic_p99_us"] / solo_p99, 3) if solo_p99 else 0.0
            with open(out_csv, "a" if not write_header else "w", newline="") as f:
                w = csv.DictWriter(f, fieldnames=["rep","arm","vic_p50_us","vic_p99_us","ratio","vic_p999_us","nei_kops","BW1ms","BW5ms","BW20ms","BW100ms","revisit_us","cnp_delta"])
                if write_header:
                    w.writeheader()
                    write_header = False
                w.writerow(r)
            print(f"r{rep:02d} {r['arm']:>16} p99={r['vic_p99_us']:6.3f} p999={r['vic_p999_us']:6.3f} kops={r['nei_kops']:5.1f} cnp={r['cnp_delta']}", flush=True)
finally:
    stop_servers()

print(f"STAGE5_DWELL_DONE -> {out_csv}", flush=True)
