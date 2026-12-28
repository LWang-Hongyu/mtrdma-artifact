#define _GNU_SOURCE
#include <errno.h>
#include <infiniband/verbs.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static uint64_t mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static int file_exists(const char *path) {
    return access(path, F_OK) == 0;
}

static uint64_t read_u64_file(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    unsigned long long v = 0;
    if (fscanf(f, "%llu", &v) != 1) v = 0;
    fclose(f);
    return (uint64_t)v;
}

static void write_ready(const char *sync_dir, int wid, uint64_t prefill_ok, uint64_t prefill_fail, double prefill_ms) {
    char tmp[512], dst[512];
    snprintf(tmp, sizeof(tmp), "%s/bg_%d.ready.tmp", sync_dir, wid);
    snprintf(dst, sizeof(dst), "%s/bg_%d.ready", sync_dir, wid);
    FILE *f = fopen(tmp, "w");
    if (f) {
        fprintf(f, "pid=%d prefill_ok=%llu prefill_fail=%llu prefill_ms=%.2f mono_ns=%llu\n",
                (int)getpid(), (unsigned long long)prefill_ok, (unsigned long long)prefill_fail,
                prefill_ms, (unsigned long long)mono_ns());
        fclose(f);
        rename(tmp, dst);
    }
}

static void sleep_until_ns(uint64_t target_ns) {
    uint64_t now = mono_ns();
    if (target_ns <= now) return;
    uint64_t diff = target_ns - now;
    struct timespec req = {
        .tv_sec = (time_t)(diff / 1000000000ull),
        .tv_nsec = (long)(diff % 1000000000ull)
    };
    while (nanosleep(&req, &req) != 0 && errno == EINTR) {}
}

int main(int argc, char **argv) {
    const char *dev = "mlx5_2";
    const char *sync_dir = NULL;
    const char *event_csv = NULL;
    int wid = 0;
    int n_mrs = 200;
    size_t sz = 65536;
    double local_rate = 0.0; /* ops/s for A4 local dereg limiter */

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-d") && i + 1 < argc) dev = argv[++i];
        else if (!strcmp(argv[i], "-S") && i + 1 < argc) sync_dir = argv[++i];
        else if (!strcmp(argv[i], "-E") && i + 1 < argc) event_csv = argv[++i];
        else if (!strcmp(argv[i], "-w") && i + 1 < argc) wid = atoi(argv[++i]);
        else if (!strcmp(argv[i], "-n") && i + 1 < argc) n_mrs = atoi(argv[++i]);
        else if (!strcmp(argv[i], "-s") && i + 1 < argc) sz = strtoul(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "-L") && i + 1 < argc) local_rate = atof(argv[++i]);
    }
    if (!sync_dir) {
        fprintf(stderr, "missing -S <sync_dir>\n");
        return 2;
    }

    int nd = 0;
    struct ibv_device **list = ibv_get_device_list(&nd);
    struct ibv_context *ctx = NULL;
    for (int i = 0; i < nd; i++) {
        if (!strcmp(ibv_get_device_name(list[i]), dev)) {
            ctx = ibv_open_device(list[i]);
            break;
        }
    }
    if (!ctx) {
        fprintf(stderr, "open_device(%s) failed: %s\n", dev, strerror(errno));
        if (list) ibv_free_device_list(list);
        return 1;
    }
    if (list) ibv_free_device_list(list);

    struct ibv_pd *pd = ibv_alloc_pd(ctx);
    if (!pd) {
        fprintf(stderr, "alloc_pd failed: %s\n", strerror(errno));
        return 1;
    }

    void **bufs = calloc((size_t)n_mrs, sizeof(void *));
    struct ibv_mr **mrs = calloc((size_t)n_mrs, sizeof(struct ibv_mr *));
    for (int i = 0; i < n_mrs; i++) {
        bufs[i] = aligned_alloc(4096, sz);
        if (!bufs[i]) {
            fprintf(stderr, "aligned_alloc failed at %d\n", i);
            return 1;
        }
        memset(bufs[i], (wid * 17 + i) & 0xff, sz);
    }

    /* Pre-fill phase (outside measurement window) */
    uint64_t pf0 = mono_ns();
    uint64_t pf_ok = 0, pf_fail = 0;
    for (int i = 0; i < n_mrs; i++) {
        mrs[i] = ibv_reg_mr(pd, bufs[i], sz, IBV_ACCESS_LOCAL_WRITE);
        if (mrs[i]) pf_ok++;
        else pf_fail++;
    }
    double pf_ms = (double)(mono_ns() - pf0) * 1e-6;
    write_ready(sync_dir, wid, pf_ok, pf_fail, pf_ms);

    char go_warmup[512], go_fg[512], stop_file[512], fg_done_file[512];
    snprintf(go_warmup, sizeof(go_warmup), "%s/go_warmup", sync_dir);
    snprintf(go_fg, sizeof(go_fg), "%s/go_fg", sync_dir);
    snprintf(stop_file, sizeof(stop_file), "%s/stop", sync_dir);
    snprintf(fg_done_file, sizeof(fg_done_file), "%s/fg_done", sync_dir);

    while (!file_exists(go_warmup) && !file_exists(stop_file)) {
        usleep(200);
    }

    uint64_t t_warm = read_u64_file(go_warmup);
    if (!t_warm) t_warm = mono_ns();

    uint64_t t_fg = 0;
    uint64_t t_fg_end = 0;
    uint64_t local_interval_ns = (local_rate > 0.0) ? (uint64_t)(1e9 / local_rate) : 0;
    uint64_t local_next_ns = 0;

    uint64_t pairs_pre = 0, pairs_1s = 0, pairs_30s = 0, pairs_overlap = 0;
    uint64_t reg_fail_pre = 0, reg_fail_30s = 0;
    uint64_t dereg_fail_pre = 0, dereg_fail_30s = 0;
    uint64_t per_sec[35];
    memset(per_sec, 0, sizeof(per_sec));

    FILE *ef = NULL;
    if (event_csv) {
        ef = fopen(event_csv, "w");
        if (ef) fprintf(ef, "wid,op,slot,start_ns,end_ns,ok,errno_val\n");
    }

    int slot = 0;
    while (!file_exists(stop_file)) {
        if (!t_fg && file_exists(go_fg)) {
            t_fg = read_u64_file(go_fg);
        }
        if (t_fg && !t_fg_end && file_exists(fg_done_file)) {
            t_fg_end = read_u64_file(fg_done_file);
        }

        if (mrs[slot] != NULL) {
            if (local_interval_ns > 0) {
                uint64_t now = mono_ns();
                uint64_t tgt = (local_next_ns == 0 || local_next_ns <= now)
                                   ? (now + local_interval_ns)
                                   : (local_next_ns + local_interval_ns);
                local_next_ns = tgt;
                sleep_until_ns(tgt);
            }
            if (file_exists(stop_file)) break;

            uint64_t td0 = mono_ns();
            errno = 0;
            int rc = ibv_dereg_mr(mrs[slot]);
            int e = errno;
            uint64_t td1 = mono_ns();
            if (ef) fprintf(ef, "%d,dereg,%d,%llu,%llu,%d,%d\n", wid, slot,
                            (unsigned long long)td0, (unsigned long long)td1, rc == 0 ? 1 : 0, e);
            if (rc != 0) {
                if (!t_fg || td1 < t_fg) dereg_fail_pre++;
                else if (td1 < t_fg + 30000000000ull) dereg_fail_30s++;
                usleep(100);
                continue;
            }
            mrs[slot] = NULL;
        }

        /* Re-register the freed slot until it succeeds (keeps pool intact, counts a pair only on success) */
        while (mrs[slot] == NULL && !file_exists(stop_file)) {
            if (!t_fg && file_exists(go_fg)) {
                t_fg = read_u64_file(go_fg);
            }
            if (t_fg && !t_fg_end && file_exists(fg_done_file)) {
                t_fg_end = read_u64_file(fg_done_file);
            }
            uint64_t tr0 = mono_ns();
            errno = 0;
            struct ibv_mr *mr = ibv_reg_mr(pd, bufs[slot], sz, IBV_ACCESS_LOCAL_WRITE);
            int e = errno;
            uint64_t tr1 = mono_ns();
            if (ef) fprintf(ef, "%d,reg,%d,%llu,%llu,%d,%d\n", wid, slot,
                            (unsigned long long)tr0, (unsigned long long)tr1, mr ? 1 : 0, e);
            if (mr) {
                mrs[slot] = mr;
                if (!t_fg || tr1 < t_fg) {
                    pairs_pre++;
                } else {
                    uint64_t rel = tr1 - t_fg;
                    if (rel < 30000000000ull) {
                        pairs_30s++;
                        uint64_t sec = rel / 1000000000ull;
                        if (sec < 35) per_sec[sec]++;
                        if (rel < 1000000000ull) pairs_1s++;
                    }
                    if (!t_fg_end || tr1 <= t_fg_end) {
                        pairs_overlap++;
                    }
                }
                break;
            } else {
                if (!t_fg || tr1 < t_fg) reg_fail_pre++;
                else if (tr1 < t_fg + 30000000000ull) reg_fail_30s++;
                usleep(200);
            }
        }
        slot = (slot + 1) % n_mrs;
    }

    if (ef) fclose(ef);

    /* Cleanup owned MRs */
    for (int i = 0; i < n_mrs; i++) {
        if (mrs[i]) ibv_dereg_mr(mrs[i]);
        free(bufs[i]);
    }
    free(mrs);
    free(bufs);
    ibv_dealloc_pd(pd);
    ibv_close_device(ctx);

    printf("ABG wid=%d pid=%d prefill_ok=%llu prefill_fail=%llu prefill_ms=%.2f "
           "pairs_pre=%llu pairs_1s=%llu pairs_30s=%llu pairs_overlap=%llu "
           "reg_fail_pre=%llu reg_fail_30s=%llu dereg_fail_pre=%llu dereg_fail_30s=%llu per_sec=",
           wid, (int)getpid(),
           (unsigned long long)pf_ok, (unsigned long long)pf_fail, pf_ms,
           (unsigned long long)pairs_pre, (unsigned long long)pairs_1s,
           (unsigned long long)pairs_30s, (unsigned long long)pairs_overlap,
           (unsigned long long)reg_fail_pre, (unsigned long long)reg_fail_30s,
           (unsigned long long)dereg_fail_pre, (unsigned long long)dereg_fail_30s);
    for (int s = 0; s < 30; s++) {
        printf("%s%llu", s ? ":" : "", (unsigned long long)per_sec[s]);
    }
    printf("\n");
    return 0;
}
