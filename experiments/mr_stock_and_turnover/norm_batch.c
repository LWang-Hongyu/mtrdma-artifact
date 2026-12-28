#define _GNU_SOURCE
#include <errno.h>
#include <infiniband/verbs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static double now_s(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec * 1e-9;
}

int main(int argc, char **argv) {
    const char *dev = "mlx5_2";
    int n_mr = 500;
    size_t sz = 65536;
    int hold_ms = 0; /* 0=hold until signaled / sleep 3000ms */
    int skip_dereg = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-d") && i + 1 < argc) dev = argv[++i];
        else if (!strcmp(argv[i], "-n") && i + 1 < argc) n_mr = atoi(argv[++i]);
        else if (!strcmp(argv[i], "-s") && i + 1 < argc) sz = (size_t)strtoull(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "-h") && i + 1 < argc) hold_ms = atoi(argv[++i]);
        else if (!strcmp(argv[i], "-k")) skip_dereg = 1;
    }
    int nd = 0;
    struct ibv_device **list = ibv_get_device_list(&nd);
    struct ibv_context *ctx = NULL;
    for (int i = 0; i < nd; i++) {
        if (!strcmp(ibv_get_device_name(list[i]), dev)) { ctx = ibv_open_device(list[i]); break; }
    }
    if (list) ibv_free_device_list(list);
    if (!ctx) { fprintf(stderr, "open dev failed\n"); return 1; }
    struct ibv_pd *pd = ibv_alloc_pd(ctx);
    if (!pd) { fprintf(stderr, "alloc pd failed\n"); return 1; }

    void **bufs = calloc(n_mr, sizeof(void *));
    struct ibv_mr **mrs = calloc(n_mr, sizeof(struct ibv_mr *));
    for (int i = 0; i < n_mr; i++) {
        if (posix_memalign(&bufs[i], 4096, sz) != 0) bufs[i] = calloc(1, sz);
        memset(bufs[i], 0x33, 64);
    }

    int ok = 0, fail = 0, first_e = 0;
    double t0 = now_s();
    for (int i = 0; i < n_mr; i++) {
        errno = 0;
        mrs[i] = ibv_reg_mr(pd, bufs[i], sz, IBV_ACCESS_LOCAL_WRITE);
        if (mrs[i]) ok++;
        else { fail++; if (!first_e) first_e = errno; }
    }
    double t1 = now_s();
    double reg_ms = (t1 - t0) * 1000.0;

    if (hold_ms > 0) usleep((useconds_t)hold_ms * 1000);

    int dok = 0;
    double d0 = now_s();
    if (!skip_dereg) {
        for (int i = 0; i < n_mr; i++) {
            if (mrs[i] && ibv_dereg_mr(mrs[i]) == 0) { dok++; mrs[i] = NULL; }
        }
    }
    double d1 = now_s();
    printf("BATCH ok=%d fail=%d first_e=%d reg_ms=%.2f dereg_ok=%d dereg_ms=%.2f\n",
           ok, fail, first_e, reg_ms, dok, (d1 - d0) * 1000.0);
    fflush(stdout);
    for (int i = 0; i < n_mr; i++) free(bufs[i]);
    free(bufs); free(mrs);
    ibv_dealloc_pd(pd);
    ibv_close_device(ctx);
    return fail > 0 ? 2 : 0;
}
