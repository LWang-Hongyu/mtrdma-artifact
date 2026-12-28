#define _GNU_SOURCE
#include <errno.h>
#include <infiniband/verbs.h>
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

int main(int argc, char **argv) {
    const char *dev = "mlx5_2";
    const char *sync_dir = NULL;
    const char *event_csv = NULL;
    int n_mrs = 500;
    size_t sz = 65536;
    double window_s = 30.0;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-d") && i + 1 < argc) dev = argv[++i];
        else if (!strcmp(argv[i], "-S") && i + 1 < argc) sync_dir = argv[++i];
        else if (!strcmp(argv[i], "-E") && i + 1 < argc) event_csv = argv[++i];
        else if (!strcmp(argv[i], "-n") && i + 1 < argc) n_mrs = atoi(argv[++i]);
        else if (!strcmp(argv[i], "-s") && i + 1 < argc) sz = strtoul(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "-W") && i + 1 < argc) window_s = atof(argv[++i]);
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
        memset(bufs[i], (i * 31 + 7) & 0xff, sz);
    }

    /* Signal ready (initialized, unregistered) */
    char tmp[512], dst[512], go_fg[512], stop_file[512], fg_done[512];
    snprintf(tmp, sizeof(tmp), "%s/fg.ready.tmp", sync_dir);
    snprintf(dst, sizeof(dst), "%s/fg.ready", sync_dir);
    snprintf(go_fg, sizeof(go_fg), "%s/go_fg", sync_dir);
    snprintf(stop_file, sizeof(stop_file), "%s/stop", sync_dir);
    snprintf(fg_done, sizeof(fg_done), "%s/fg_done", sync_dir);

    FILE *rf = fopen(tmp, "w");
    if (rf) {
        fprintf(rf, "pid=%d mono_ns=%llu\n", (int)getpid(), (unsigned long long)mono_ns());
        fclose(rf);
        rename(tmp, dst);
    }

    while (!file_exists(go_fg) && !file_exists(stop_file)) {
        usleep(100);
    }

    uint64_t t0 = read_u64_file(go_fg);
    if (!t0) t0 = mono_ns();
    uint64_t deadline = t0 + (uint64_t)(window_s * 1e9);

    FILE *ef = NULL;
    if (event_csv) {
        ef = fopen(event_csv, "w");
        if (ef) fprintf(ef, "idx,start_ns,end_ns,rel_start_ms,rel_end_ms,ok,errno_val\n");
    }

    int ok = 0, fail = 0, censored = 0;
    uint64_t first_ns = 0, last_ns = 0;
    uint64_t b_start = mono_ns();

    for (int i = 0; i < n_mrs; i++) {
        uint64_t s = mono_ns();
        if (s >= deadline || file_exists(stop_file)) {
            censored = 1;
            break;
        }
        errno = 0;
        struct ibv_mr *mr = ibv_reg_mr(pd, bufs[i], sz, IBV_ACCESS_LOCAL_WRITE);
        int e = errno;
        uint64_t t = mono_ns();
        if (!first_ns) first_ns = s;
        last_ns = t;
        if (mr) {
            mrs[i] = mr;
            ok++;
        } else {
            fail++;
        }
        if (ef) {
            fprintf(ef, "%d,%llu,%llu,%.4f,%.4f,%d,%d\n",
                    i, (unsigned long long)s, (unsigned long long)t,
                    (double)((int64_t)(s - t0)) * 1e-6,
                    (double)((int64_t)(t - t0)) * 1e-6,
                    mr ? 1 : 0, e);
        }
        if (t >= deadline) {
            if (i + 1 < n_mrs) censored = 1;
            break;
        }
    }
    uint64_t b_end = mono_ns();
    if (ef) fclose(ef);

    /* Publish fg completion timestamp for background overlap accounting */
    snprintf(tmp, sizeof(tmp), "%s/fg_done.tmp", sync_dir);
    FILE *df = fopen(tmp, "w");
    if (df) {
        fprintf(df, "%llu\n", (unsigned long long)b_end);
        fclose(df);
        rename(tmp, fg_done);
    }

    /* Hold new MRs until end of fixed window */
    while (!file_exists(stop_file)) {
        usleep(5000);
    }

    for (int i = 0; i < n_mrs; i++) {
        if (mrs[i]) ibv_dereg_mr(mrs[i]);
        free(bufs[i]);
    }
    free(mrs);
    free(bufs);
    ibv_dealloc_pd(pd);
    ibv_close_device(ctx);

    double elapsed_ms = (double)(b_end - t0) * 1e-6;
    double dur_ms = (double)(b_end - b_start) * 1e-6;
    printf("AFG pid=%d target=%d ok=%d fail=%d censored=%d complete=%d "
           "elapsed_from_barrier_ms=%.3f batch_dur_ms=%.3f start_ns=%llu end_ns=%llu\n",
           (int)getpid(), n_mrs, ok, fail, censored, (ok == n_mrs && !censored) ? 1 : 0,
           elapsed_ms, dur_ms, (unsigned long long)b_start, (unsigned long long)b_end);
    return 0;
}
