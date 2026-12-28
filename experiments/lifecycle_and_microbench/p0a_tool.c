/* p0a_tool.c - P0-A acceptance harness.  One binary, five subcommands.
 *
 * Linked against the unified static libs like robust.c/pending.c.  Subcommands
 * that touch provider objects (steady/qpstop/qpchurn) are meant to run under
 * LD_PRELOAD of the fault-injection intercept so lifecycle faults apply.
 * hold-mutex and sample attach the tenant ledger directly.
 */
#include <infiniband/verbs.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "shm/shared_memory_tenant.h"

static void die(const char *m) {
    fprintf(stderr, "P0A_FAIL %s errno=%d\n", m, errno);
    exit(3);
}

static double now_s(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + t.tv_nsec * 1e-9;
}

static struct ibv_context *open_mlx5_2(void) {
    struct ibv_device **ds = ibv_get_device_list(NULL);
    if (!ds) die("get_device_list");
    struct ibv_context *ctx = NULL;
    for (int i = 0; ds[i]; i++)
        if (!strcmp(ibv_get_device_name(ds[i]), "mlx5_2"))
            ctx = ibv_open_device(ds[i]);
    if (!ctx) die("open mlx5_2");
    return ctx;
}

/* hold-mutex: take the global tenant_shm mutex and stop.  The driver kills
 * this process while it holds the lock; the next acquirer must recover via
 * EOWNERDEAD and make progress. */
static void hold_mutex(void) {
    if (tenant_shm_init() != 0) die("tenant_shm_init");
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    if (!shm) die("tenant_shm_get_ptr");
    tenant_shm_lock(shm);
    printf("P0A_HOLD pid=%ld\n", (long)getpid());
    fflush(stdout);
    raise(SIGSTOP);
    tenant_shm_unlock(shm);
    printf("P0A_HOLD_RELEASED\n");
}

/* sample TID MS: emit tenant usage CSV on stdout every 100 ms. */
static void sample(uint32_t tenant, int ms) {
    if (tenant_shm_init() != 0) die("tenant_shm_init");
    double t0 = now_s();
    printf("rel_ms,qp,mr,bytes,pending_qp,pending_mr,pending_bytes,rc\n");
    fflush(stdout);
    while ((now_s() - t0) * 1000.0 < ms) {
        tenant_resource_usage_t u;
        int rc = tenant_get_resource_usage(tenant, &u);
        printf("%.0f,%d,%d,%llu,%u,%u,%llu,%d\n",
               (now_s() - t0) * 1000.0, rc == 0 ? u.qp_count : -1,
               rc == 0 ? u.mr_count : -1,
               (unsigned long long)(rc == 0 ? u.memory_used : 0),
               rc == 0 ? u.qp_pending_destroy_count : 0xffffffffu,
               rc == 0 ? u.mr_pending_destroy_count : 0xffffffffu,
               (unsigned long long)(rc == 0 ? u.mr_pending_destroy_bytes : 0),
               rc);
        fflush(stdout);
        usleep(100000);
    }
}

/* steady <mr|qp> K: hold K live provider objects across a SIGSTOP window. */
static void steady(const char *kind, int k) {
    struct ibv_context *ctx = open_mlx5_2();
    struct ibv_pd *pd = ibv_alloc_pd(ctx);
    if (!pd) die("alloc_pd");
    static void *buf[512];
    static struct ibv_mr *mr[512];
    static struct ibv_qp *qp[512];
    if (k > 512) die("k too large");
    int made = 0;
    if (!strcmp(kind, "mr")) {
        for (int i = 0; i < k; i++) {
            buf[i] = aligned_alloc(4096, 4096);
            if (!buf[i]) die("alloc");
            memset(buf[i], 1, 4096);
            mr[i] = ibv_reg_mr(pd, buf[i], 4096, IBV_ACCESS_LOCAL_WRITE);
            if (!mr[i]) die("reg_mr");
            made++;
        }
    } else {
        for (int i = 0; i < k; i++) {
            struct ibv_qp_init_attr a;
            memset(&a, 0, sizeof(a));
            a.qp_type = IBV_QPT_RC;
            a.send_cq = ibv_create_cq(ctx, 1, NULL, NULL, 0);
            a.recv_cq = a.send_cq;
            a.cap.max_send_wr = 1;
            a.cap.max_recv_wr = 1;
            qp[i] = ibv_create_qp(pd, &a);
            if (!qp[i]) die("create_qp");
            made++;
        }
    }
    printf("P0A_STEADY pid=%ld kind=%s live=%d\n", (long)getpid(), kind, made);
    fflush(stdout);
    raise(SIGSTOP);
    int destroyed = 0, failed = 0;
    if (!strcmp(kind, "mr")) {
        for (int i = 0; i < made; i++)
            if (mr[i] && ibv_dereg_mr(mr[i]) == 0) destroyed++;
            else failed++;
    } else {
        for (int i = 0; i < made; i++)
            if (qp[i] && ibv_destroy_qp(qp[i]) == 0) destroyed++;
            else failed++;
    }
    printf("P0A_STEADY_DONE pid=%ld destroyed=%d failed=%d\n",
           (long)getpid(), destroyed, failed);
    fflush(stdout);
    ibv_dealloc_pd(pd);
    ibv_close_device(ctx);
    if (failed) exit(4);
}

/* qpstop stop: one QP whose provider create succeeded; the hooked library
 * stops at qp_after_provider before the local commit.  After SIGCONT the
 * commit completes and a second create verifies post-commit progress.
 * qpstop probe: a single create attempt; reports admission outcome. */
static void qpstop(const char *mode) {
    struct ibv_context *ctx = open_mlx5_2();
    struct ibv_pd *pd = ibv_alloc_pd(ctx);
    if (!pd) die("alloc_pd");
    struct ibv_qp_init_attr a;
    memset(&a, 0, sizeof(a));
    a.qp_type = IBV_QPT_RC;
    a.send_cq = ibv_create_cq(ctx, 1, NULL, NULL, 0);
    a.recv_cq = a.send_cq;
    a.cap.max_send_wr = 1;
    a.cap.max_recv_wr = 1;
    struct ibv_qp *q1 = ibv_create_qp(pd, &a);
    if (!strcmp(mode, "probe")) {
        printf("P0A_PROBE rc=%d errno=%d\n", q1 ? 0 : 1, q1 ? 0 : errno);
        fflush(stdout);
        if (q1) ibv_destroy_qp(q1);
        ibv_dealloc_pd(pd);
        ibv_close_device(ctx);
        return;
    }
    if (!q1) die("qpstop create 1");
    /* Under MTRDMA_FAULTS=qp_after_provider the stop happens inside the
     * create call above; reaching this line means the commit completed.  The
     * fault point fires on every successful provider create, so disable it
     * here to keep the post-commit progress create clean. */
    unsetenv("MTRDMA_FAULTS");
    struct ibv_qp *q2 = ibv_create_qp(pd, &a);
    printf("P0A_QPSTOP pid=%ld q1=%d q2=%d\n", (long)getpid(), !!q1, !!q2);
    fflush(stdout);
    if (q1) ibv_destroy_qp(q1);
    if (q2) ibv_destroy_qp(q2);
    ibv_dealloc_pd(pd);
    ibv_close_device(ctx);
}

/* A1: concurrent bytes race.  Threads each attempt ITERS registrations of
 * BYTES bytes (hold 150ms then dereg).  Admission is atomic under the tenant
 * lock, so the sum of simultaneously held registrations must never exceed the
 * tenant bytes quota: the arm samples the ledger during the race to prove it. */
static struct ibv_pd *g_race_pd;
static unsigned long g_race_bytes;
static int g_race_iters;
static volatile unsigned long g_race_ok_bytes;
static pthread_mutex_t g_race_lock = PTHREAD_MUTEX_INITIALIZER;

static void *bytesrace_thread(void *arg) {
    (void)arg;
    void *p = aligned_alloc(4096, g_race_bytes);
    if (!p) return NULL;
    memset(p, 1, g_race_bytes);
    int ok = 0, fail = 0;
    for (int i = 0; i < g_race_iters; i++) {
        struct ibv_mr *m = ibv_reg_mr(g_race_pd, p, g_race_bytes, IBV_ACCESS_LOCAL_WRITE);
        if (m) {
            usleep(150000);
            ibv_dereg_mr(m);
            ok++;
            pthread_mutex_lock(&g_race_lock);
            g_race_ok_bytes += g_race_bytes;
            pthread_mutex_unlock(&g_race_lock);
        } else {
            fail++;
        }
    }
    free(p);
    return (void *)(long)((ok << 16) | (fail & 0xffff));
}

static void bytesrace(int threads, int iters, unsigned long bytes) {
    struct ibv_context *ctx = open_mlx5_2();
    g_race_pd = ibv_alloc_pd(ctx);
    if (!g_race_pd) die("alloc_pd");
    g_race_bytes = bytes;
    g_race_iters = iters;
    g_race_ok_bytes = 0;
    pthread_t th[32];
    if (threads > 32) die("threads too many");
    for (int i = 0; i < threads; i++)
        if (pthread_create(&th[i], NULL, bytesrace_thread, NULL)) die("pthread_create");
    unsigned long okb = 0;
    long okt = 0, failt = 0;
    for (int i = 0; i < threads; i++) {
        void *ret;
        pthread_join(th[i], &ret);
        long r = (long)ret;
        okt += r >> 16;
        failt += r & 0xffff;
    }
    okb = g_race_ok_bytes;
    printf("RACE threads=%d iters=%d bytes=%lu ok=%ld fail=%ld ok_bytes=%lu\n",
           threads, iters, bytes, okt, failt, okb);
    fflush(stdout);
    ibv_dealloc_pd(g_race_pd);
    ibv_close_device(ctx);
}

/* A1: quota-dimension orthogonality probe.  Registers SIZE-byte MRs against
 * a tenant whose COUNT or BYTES quota is the binding constraint; expects
 * exactly EXPECT successful registrations before the first refusal, then
 * verifies a clean restore after deregistration (no leak, no double refund). */
static void quotaprobe(unsigned size, int expect) {
    struct ibv_context *ctx = open_mlx5_2();
    struct ibv_pd *pd = ibv_alloc_pd(ctx);
    if (!pd) die("alloc_pd");
    void *buf = aligned_alloc(4096, size);
    if (!buf) die("alloc");
    memset(buf, 1, size);
    struct ibv_mr *mrs[512];
    int n = 0, ok = 0, firstfail = -1;
    int limit = expect + 8;
    for (int i = 0; i < limit; i++) {
        mrs[n] = ibv_reg_mr(pd, buf, size, IBV_ACCESS_LOCAL_WRITE);
        if (mrs[n]) { ok++; n++; }
        else { firstfail = i; break; }
    }
    for (int i = 0; i < n; i++) ibv_dereg_mr(mrs[i]);
    struct ibv_mr *m2 = ibv_reg_mr(pd, buf, size, IBV_ACCESS_LOCAL_WRITE);
    int restore = m2 ? 1 : 0;
    if (m2) ibv_dereg_mr(m2);
    printf("PROBE ok=%d expect=%d firstfail=%d RESTORE=%d\n", ok, expect, firstfail, restore);
    fflush(stdout);
    free(buf);
    ibv_dealloc_pd(pd);
    ibv_close_device(ctx);
}

/* A1: concurrent critical-window race.  THREADS threads do continuous
 * reg/dereg pairs for SECS seconds while (orchestrated by the arm) another
 * process is parked inside its provider critical window and the daemon
 * reconciles through it. */
static volatile int g_win_stop;
static unsigned long g_win_ok, g_win_fail;
static void *winrace_thread(void *arg) {
    struct ibv_pd *pd = arg;
    void *p = aligned_alloc(4096, 4096);
    memset(p, 1, 4096);
    while (!g_win_stop) {
        struct ibv_mr *m = ibv_reg_mr(pd, p, 4096, IBV_ACCESS_LOCAL_WRITE);
        if (m && ibv_dereg_mr(m) == 0) __atomic_fetch_add(&g_win_ok, 1, __ATOMIC_RELAXED);
        else __atomic_fetch_add(&g_win_fail, 1, __ATOMIC_RELAXED);
    }
    free(p);
    return NULL;
}

static void winrace(int secs, int threads) {
    struct ibv_context *ctx = open_mlx5_2();
    struct ibv_pd *pd = ibv_alloc_pd(ctx);
    if (!pd) die("alloc_pd");
    g_win_stop = 0;
    g_win_ok = g_win_fail = 0;
    pthread_t th[32];
    if (threads > 32) die("threads too many");
    for (int i = 0; i < threads; i++)
        if (pthread_create(&th[i], NULL, winrace_thread, pd)) die("pthread_create");
    struct timespec ts = {secs, 0};
    nanosleep(&ts, NULL);
    g_win_stop = 1;
    long ok = 0, fail = 0;
    for (int i = 0; i < threads; i++) {
        void *ret;
        pthread_join(th[i], &ret);
    }
    ok = g_win_ok; fail = g_win_fail;
    printf("RACE secs=%d threads=%d ok=%ld fail=%ld\n", secs, threads, ok, fail);
    fflush(stdout);
    ibv_dealloc_pd(pd);
    ibv_close_device(ctx);
}

/* A1: fork inheritance.  Parent initializes the intercept (registers one MR),
 * forks a child that only sleeps (no verbs in child: verbs resources are not
 * fork-safe), then parks so the arm can SIGKILL it.  Daemon GC + netlink
 * reconcile must converge the ledger to the live set while the child is
 * still running. */
static void forkmr(int hold) {
    struct ibv_context *ctx = open_mlx5_2();
    struct ibv_pd *pd = ibv_alloc_pd(ctx);
    if (!pd) die("alloc_pd");
    void *buf = aligned_alloc(4096, 4096);
    memset(buf, 1, 4096);
    struct ibv_mr *m = ibv_reg_mr(pd, buf, 4096, IBV_ACCESS_LOCAL_WRITE);
    if (!m) die("reg_mr");
    pid_t c = fork();
    if (c == 0) {
        printf("FORKC pid=%ld\n", (long)getpid());
        fflush(stdout);
        struct timespec ts = {hold, 0};
        nanosleep(&ts, NULL);
        printf("FORKC_EXIT\n");
        _exit(0);
    }
    printf("FORKP pid=%ld child=%ld\n", (long)getpid(), (long)c);
    fflush(stdout);
    struct timespec ts = {hold + 30, 0};
    nanosleep(&ts, NULL);
    printf("FORKP_EXIT\n");
}

/* A3/E03: MR-pool churn aggressor.  Holds NQP QPs and a POOL-entry MR pool,
 * then churns ITERS rotate rounds (dereg a slice, re-register it). */
static void poolchurn(int nqp, int pool, int iters) {
    struct ibv_context *ctx = open_mlx5_2();
    struct ibv_pd *pd = ibv_alloc_pd(ctx);
    if (!pd) die("alloc_pd");
    struct ibv_cq *cqs[8];
    struct ibv_qp *qps[8];
    int nq = nqp > 8 ? 8 : nqp;
    for (int i = 0; i < nq; i++) {
        cqs[i] = ibv_create_cq(ctx, 1, NULL, NULL, 0);
        struct ibv_qp_init_attr a;
        memset(&a, 0, sizeof(a));
        a.qp_type = IBV_QPT_RC;
        a.send_cq = cqs[i]; a.recv_cq = cqs[i];
        a.cap.max_send_wr = 1; a.cap.max_recv_wr = 1;
        qps[i] = ibv_create_qp(pd, &a);
        if (!qps[i]) die("create_qp");
    }
    void *buf = aligned_alloc(4096, 4096);
    memset(buf, 1, 4096);
    struct ibv_mr **mrs = calloc(pool, sizeof(*mrs));
    long okreg = 0, failreg = 0;
    for (int i = 0; i < pool; i++) {
        mrs[i] = ibv_reg_mr(pd, buf, 4096, IBV_ACCESS_LOCAL_WRITE);
        if (mrs[i]) okreg++; else failreg++;
    }
    printf("POOL armed pool=%d ok=%ld fail=%ld\n", pool, okreg, failreg);
    fflush(stdout);
    int slice = pool / 8 > 0 ? pool / 8 : 1;
    long ch_ok = 0, ch_fail = 0;
    for (int r = 0; r < iters; r++) {
        for (int i = 0; i < pool; i += slice) {
            for (int j = i; j < i + slice && j < pool; j++) {
                if (mrs[j]) ibv_dereg_mr(mrs[j]);
                mrs[j] = ibv_reg_mr(pd, buf, 4096, IBV_ACCESS_LOCAL_WRITE);
                if (mrs[j]) ch_ok++; else ch_fail++;
            }
        }
        printf("CHURN round=%d ok=%ld fail=%ld\n", r, ch_ok, ch_fail);
        fflush(stdout);
    }
    for (int i = 0; i < nq; i++) {
        if (qps[i]) ibv_destroy_qp(qps[i]);
        if (cqs[i]) ibv_destroy_cq(cqs[i]);
    }
    for (int i = 0; i < pool; i++) if (mrs[i]) ibv_dereg_mr(mrs[i]);
    free(mrs); free(buf);
    printf("POOLCHURN_DONE churn_ok=%ld churn_fail=%ld\n", ch_ok, ch_fail);
    fflush(stdout);
    ibv_dealloc_pd(pd);
    ibv_close_device(ctx);
}

/* A3/E03: victim QP create/destroy latency probe.  Prints per-op stats. */
static int cmp_us(const void *a, const void *b) {
    unsigned x = *(const unsigned *)a, y = *(const unsigned *)b;
    return x < y ? -1 : x > y;
}

static void qplat(int k) {
    struct ibv_context *ctx = open_mlx5_2();
    struct ibv_pd *pd = ibv_alloc_pd(ctx);
    if (!pd) die("alloc_pd");
    unsigned *lat = calloc(k, sizeof(unsigned));
    long ok = 0, fail = 0;
    for (int i = 0; i < k; i++) {
        struct ibv_cq *cq = ibv_create_cq(ctx, 1, NULL, NULL, 0);
        struct ibv_qp_init_attr a;
        memset(&a, 0, sizeof(a));
        a.qp_type = IBV_QPT_RC;
        a.send_cq = cq; a.recv_cq = cq;
        a.cap.max_send_wr = 1; a.cap.max_recv_wr = 1;
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        struct ibv_qp *q = ibv_create_qp(pd, &a);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        if (cq) ibv_destroy_cq(cq);
        if (q) {
            ibv_destroy_qp(q);
            ok++;
            lat[ok - 1] = (unsigned)((t1.tv_sec - t0.tv_sec) * 1000000 +
                                     (t1.tv_nsec - t0.tv_nsec) / 1000);
        } else {
            fail++;
        }
    }
    qsort(lat, ok, sizeof(unsigned), cmp_us);
    unsigned p50 = ok ? lat[ok / 2] : 0;
    unsigned p99 = ok ? lat[ok * 99 / 100] : 0;
    unsigned mx = ok ? lat[ok - 1] : 0;
    double sum = 0;
    for (int i = 0; i < ok; i++) sum += lat[i];
    printf("QPLAT ok=%ld fail=%ld avg=%.1fus p50=%u p99=%u max=%u\n",
           ok, fail, ok ? sum / ok : 0, p50, p99, mx);
    fflush(stdout);
    free(lat);
    ibv_dealloc_pd(pd);
    ibv_close_device(ctx);
}

/* stale TID ITERS: while real churn advances the accounting sequence, read a
 * sequence, wait until it provably moved, then write back against the old
 * sequence.  Must always return -2; a 0 would mean fabricated kernel counts
 * overwrote the ledger. */
static void stale_probe(uint32_t tenant, int iters) {
    if (tenant_shm_init() != 0) die("tenant_shm_init");
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    if (!shm || tenant >= MAX_TENANTS) die("tenant_shm_get_ptr");
    for (int i = 0; i < iters; i++) {
        uint64_t s = __atomic_load_n(&shm->tenants[tenant].accounting_sequence,
                                     __ATOMIC_ACQUIRE);
        int moved = 0;
        for (int t = 0; t < 4000; t++) {
            uint64_t cur = __atomic_load_n(&shm->tenants[tenant].accounting_sequence,
                                           __ATOMIC_ACQUIRE);
            if (cur != s) { moved = 1; break; }
            usleep(500);
        }
        if (!moved) die("churn did not advance sequence");
        int rc = tenant_reconcile_resource_usage(tenant, 0, 0, 0, 0, 0, s);
        printf("P0A_STALE iter=%d rc=%d\n", i, rc);
        fflush(stdout);
        if (rc == 0) {
            fprintf(stderr, "P0A_FAIL stale writeback succeeded\n");
            exit(4);
        }
    }
    printf("P0A_STALE_DONE iters=%d\n", iters);
}

/* qpchurn K: K sequential QP create/destroy pairs. */
static void qpchurn(int k) {
    struct ibv_context *ctx = open_mlx5_2();
    struct ibv_pd *pd = ibv_alloc_pd(ctx);
    if (!pd) die("alloc_pd");
    int ok = 0, fail = 0;
    for (int i = 0; i < k; i++) {
        struct ibv_qp_init_attr a;
        memset(&a, 0, sizeof(a));
        a.qp_type = IBV_QPT_RC;
        a.send_cq = ibv_create_cq(ctx, 1, NULL, NULL, 0);
        a.recv_cq = a.send_cq;
        a.cap.max_send_wr = 1;
        a.cap.max_recv_wr = 1;
        struct ibv_cq *cq = a.send_cq;
        struct ibv_qp *q = ibv_create_qp(pd, &a);
        if (q && ibv_destroy_qp(q) == 0) ok++;
        else fail++;
        if (cq) ibv_destroy_cq(cq);
    }
    printf("P0A_QPCHURN ok=%d fail=%d\n", ok, fail);
    fflush(stdout);
    ibv_dealloc_pd(pd);
    ibv_close_device(ctx);
    if (fail) exit(4);
}

int main(int argc, char **argv) {
    if (argc >= 2 && !strcmp(argv[1], "hold-mutex")) { hold_mutex(); return 0; }
    if (argc >= 4 && !strcmp(argv[1], "sample")) { sample((uint32_t)strtoul(argv[2], NULL, 10), atoi(argv[3])); return 0; }
    if (argc >= 4 && !strcmp(argv[1], "steady")) { steady(argv[2], atoi(argv[3])); return 0; }
    if (argc >= 3 && !strcmp(argv[1], "qpstop")) { qpstop(argv[2]); return 0; }
    if (argc >= 3 && !strcmp(argv[1], "qpchurn")) { qpchurn(atoi(argv[2])); return 0; }
    if (argc >= 4 && !strcmp(argv[1], "stale")) { stale_probe((uint32_t)strtoul(argv[2], NULL, 10), atoi(argv[3])); return 0; }
    if (argc >= 5 && !strcmp(argv[1], "bytesrace")) { bytesrace(atoi(argv[2]), atoi(argv[3]), strtoul(argv[4], NULL, 10)); return 0; }
    if (argc >= 4 && !strcmp(argv[1], "quotaprobe")) { quotaprobe(strtoul(argv[2], NULL, 10), atoi(argv[3])); return 0; }
    if (argc >= 4 && !strcmp(argv[1], "winrace")) { winrace(atoi(argv[2]), atoi(argv[3])); return 0; }
    if (argc >= 3 && !strcmp(argv[1], "forkmr")) { forkmr(atoi(argv[2])); return 0; }
    if (argc >= 5 && !strcmp(argv[1], "poolchurn")) { poolchurn(atoi(argv[2]), atoi(argv[3]), atoi(argv[4])); return 0; }
    if (argc >= 3 && !strcmp(argv[1], "qplat")) { qplat(atoi(argv[2])); return 0; }
    fprintf(stderr, "usage: p0a_tool hold-mutex|sample TID MS|steady mr|qp K|qpstop stop|probe|qpchurn K|stale TID ITERS\n");
    return 2;
}
