#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
#include "shared_memory_tenant.h"

static volatile sig_atomic_t g_stop = 0;
static void on_sig(int s) { (void)s; g_stop = 1; }

static uint64_t mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static uint64_t *map_pace_slot(uint32_t tid) {
    char path[128];
    snprintf(path, sizeof(path), "/dev/shm/mtrdma_pace_%u", tid);
    int fd = open(path, O_RDONLY);
    if (fd < 0) return NULL;
    void *m = mmap(NULL, sizeof(uint64_t), PROT_READ, MAP_SHARED, fd, 0);
    close(fd);
    if (m == MAP_FAILED) return NULL;
    return (uint64_t *)m;
}

int main(int argc, char **argv) {
    uint32_t tid1 = 1;
    uint32_t tid2 = 0;
    int interval_ms = 20;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-t") && i + 1 < argc) tid1 = (uint32_t)atoi(argv[++i]);
        else if (!strcmp(argv[i], "-u") && i + 1 < argc) tid2 = (uint32_t)atoi(argv[++i]);
        else if (!strcmp(argv[i], "-i") && i + 1 < argc) interval_ms = atoi(argv[++i]);
    }
    signal(SIGTERM, on_sig);
    signal(SIGINT, on_sig);

    int fd = -1;
    for (int r = 0; r < 100 && !g_stop; r++) {
        fd = shm_open(TENANT_SHM_NAME, O_RDONLY, 0);
        if (fd >= 0) break;
        usleep(20000);
    }
    if (fd < 0) return 1;
    tenant_shared_memory_t *shm = mmap(NULL, sizeof(tenant_shared_memory_t), PROT_READ, MAP_SHARED, fd, 0);
    close(fd);
    if (shm == MAP_FAILED) return 1;

    uint64_t *p1 = map_pace_slot(tid1);
    printf("epoch_s,mono_ns,mr_count,max_mr,mem_used,inflight_mr,pending_destroy_mr,total_regs,total_deregs,mr_count_t2,max_mr_t2,pace_slot_ns,pace_debt_ms\n");
    fflush(stdout);
    while (!g_stop) {
        struct timespec rt;
        clock_gettime(CLOCK_REALTIME, &rt);
        double ep = rt.tv_sec + rt.tv_nsec * 1e-9;
        uint64_t mn = mono_ns();
        int cur = __atomic_load_n(&shm->tenants[tid1].usage.mr_count, __ATOMIC_RELAXED);
        uint32_t cap = __atomic_load_n(&shm->tenants[tid1].quota.max_mr_per_tenant, __ATOMIC_RELAXED);
        uint64_t mem = __atomic_load_n(&shm->tenants[tid1].usage.memory_used, __ATOMIC_RELAXED);
        uint32_t inf = __atomic_load_n(&shm->tenants[tid1].usage.mr_inflight_count, __ATOMIC_RELAXED);
        uint32_t pnd = __atomic_load_n(&shm->tenants[tid1].usage.mr_pending_destroy_count, __ATOMIC_RELAXED);
        uint64_t regs = __atomic_load_n(&shm->tenants[tid1].usage.total_mr_regs, __ATOMIC_RELAXED);
        uint64_t deregs = __atomic_load_n(&shm->tenants[tid1].usage.total_mr_deregs, __ATOMIC_RELAXED);
        int cur2 = 0;
        uint32_t cap2 = 0;
        if (tid2 > 0 && tid2 < MAX_TENANTS) {
            cur2 = __atomic_load_n(&shm->tenants[tid2].usage.mr_count, __ATOMIC_RELAXED);
            cap2 = __atomic_load_n(&shm->tenants[tid2].quota.max_mr_per_tenant, __ATOMIC_RELAXED);
        }
        if (!p1) p1 = map_pace_slot(tid1);
        uint64_t ps = p1 ? __atomic_load_n(p1, __ATOMIC_RELAXED) : 0;
        double debt_ms = (ps > mn) ? ((double)(ps - mn) * 1e-6) : 0.0;
        printf("%.6f,%llu,%d,%u,%llu,%u,%u,%llu,%llu,%d,%u,%llu,%.3f\n",
               ep, (unsigned long long)mn, cur, cap, (unsigned long long)mem,
               inf, pnd,
               (unsigned long long)regs, (unsigned long long)deregs,
               cur2, cap2, (unsigned long long)ps, debt_ms);
        fflush(stdout);
        usleep((useconds_t)interval_ms * 1000u);
    }
    return 0;
}
