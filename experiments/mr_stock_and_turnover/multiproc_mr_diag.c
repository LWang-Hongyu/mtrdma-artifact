#define _GNU_SOURCE
#include <errno.h>
#include <infiniband/verbs.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint64_t now_real_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

int main(int argc, char **argv) {
    const char *dev = argc > 1 ? argv[1] : "mlx5_2";
    int n_iters = argc > 2 ? atoi(argv[2]) : 5000;
    uint64_t start_real_ns = argc > 3 ? strtoull(argv[3], NULL, 10) : 0;

    int nd = 0;
    struct ibv_device **devs = ibv_get_device_list(&nd);
    if (!devs || nd <= 0) {
        fprintf(stderr, "no rdma devs\n");
        return 1;
    }
    struct ibv_device *t = NULL;
    for (int i = 0; i < nd; i++) {
        if (strcmp(ibv_get_device_name(devs[i]), dev) == 0) {
            t = devs[i];
            break;
        }
    }
    if (!t) {
        fprintf(stderr, "dev %s not found\n", dev);
        ibv_free_device_list(devs);
        return 1;
    }
    struct ibv_context *ctx = ibv_open_device(t);
    ibv_free_device_list(devs);
    if (!ctx) {
        fprintf(stderr, "ibv_open_device failed errno=%d\n", errno);
        return 1;
    }
    struct ibv_pd *pd = ibv_alloc_pd(ctx);
    if (!pd) {
        fprintf(stderr, "ibv_alloc_pd failed errno=%d\n", errno);
        ibv_close_device(ctx);
        return 1;
    }
    void *buf = NULL;
    if (posix_memalign(&buf, 4096, 4096) != 0 || !buf) {
        fprintf(stderr, "posix_memalign failed\n");
        return 1;
    }
    memset(buf, 0xA5, 4096);

    if (start_real_ns > 0) {
        struct timespec ts;
        ts.tv_sec = (time_t)(start_real_ns / 1000000000ULL);
        ts.tv_nsec = (long)(start_real_ns % 1000000000ULL);
        while (clock_nanosleep(CLOCK_REALTIME, TIMER_ABSTIME, &ts, NULL) != 0) {}
    }

    uint64_t r0 = now_real_ns();
    uint64_t t0 = now_ns();
    int ok = 0, rfail = 0, dfail = 0, first_re = 0, first_de = 0;
    for (int i = 0; i < n_iters; i++) {
        errno = 0;
        struct ibv_mr *mr = ibv_reg_mr(pd, buf, 4096, IBV_ACCESS_LOCAL_WRITE);
        if (!mr) {
            rfail++;
            if (!first_re) first_re = errno;
            continue;
        }
        errno = 0;
        int rc = ibv_dereg_mr(mr);
        if (rc != 0) {
            dfail++;
            if (!first_de) first_de = rc > 0 ? rc : errno;
        } else {
            ok++;
        }
    }
    uint64_t t1 = now_ns();
    uint64_t r1 = now_real_ns();
    printf("ok=%d rfail=%d dfail=%d first_re=%d first_de=%d elapsed_s=%.6f start_ns=%llu end_ns=%llu\n",
           ok, rfail, dfail, first_re, first_de, (t1 - t0) / 1e9,
           (unsigned long long)r0, (unsigned long long)r1);
    free(buf);
    ibv_dealloc_pd(pd);
    ibv_close_device(ctx);
    return (rfail + dfail) > 0 ? 2 : 0;
}
