#define _GNU_SOURCE
/* NO_DEBUG: Disable debug output for performance testing */
#ifdef NO_DEBUG
  #define DEBUG_FPRINTF(...) ((void)0)
#else
  #define DEBUG_FPRINTF(...) fprintf(__VA_ARGS__)
#endif


/* 禁用调试日志 - EXP-1重新测试 */
#ifdef NO_DEBUG
  #define DISABLE_FPRINTF 1
#endif

#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <inttypes.h>
#include <stdatomic.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <infiniband/verbs.h>
#include "rdma_intercept.h"
#include "ebpf/ebpf_monitor_shm.h"
#include "shm/shared_memory.h"
#include "shm/shared_memory_tenant.h"
#include "mtrdma_binding.h"

/* 函数指针类型定义 */
typedef struct ibv_qp *(*ibv_create_qp_fn)(struct ibv_pd *, struct ibv_qp_init_attr *);
typedef int (*ibv_destroy_qp_fn)(struct ibv_qp *);
typedef struct ibv_cq *(*ibv_create_cq_fn)(struct ibv_context *, int, void *, struct ibv_comp_channel *, int);
typedef int (*ibv_destroy_cq_fn)(struct ibv_cq *);
typedef struct ibv_pd *(*ibv_alloc_pd_fn)(struct ibv_context *);
typedef int (*ibv_dealloc_pd_fn)(struct ibv_pd *);
typedef int (*ibv_dereg_mr_fn)(struct ibv_mr *);
typedef struct ibv_mr *(*ibv_reg_mr_fn)(struct ibv_pd *, void *, size_t, int);
typedef struct ibv_mr *(*ibv_reg_mr_iova2_fn)(struct ibv_pd *, void *, size_t, uint64_t, unsigned int);
typedef struct ibv_qp *(*ibv_create_qp_ex_fn)(struct ibv_context *, struct ibv_qp_init_attr_ex *);
typedef struct ibv_context *(*ibv_open_device_fn)(struct ibv_device *);

/* 原始函数指针存储 */
static ibv_create_qp_fn real_ibv_create_qp = NULL;
static ibv_destroy_qp_fn real_ibv_destroy_qp = NULL;
static ibv_create_cq_fn real_ibv_create_cq = NULL;
static ibv_destroy_cq_fn real_ibv_destroy_cq = NULL;
static ibv_alloc_pd_fn real_ibv_alloc_pd = NULL;
static ibv_dealloc_pd_fn real_ibv_dealloc_pd = NULL;
static ibv_dereg_mr_fn real_ibv_dereg_mr = NULL;
static ibv_reg_mr_fn real_ibv_reg_mr = NULL;
static ibv_reg_mr_iova2_fn real_ibv_reg_mr_iova2 = NULL;
static _Thread_local bool forwarding_mr_registration;
static ibv_open_device_fn real_ibv_open_device = NULL;

/* 存储每个verbs context的原始create_qp_ex函数指针，用于拦截替换 */
#define MAX_VERBS_CONTEXTS 16
static struct {
    struct ibv_context *context;
    ibv_create_qp_ex_fn original_create_qp_ex;
} g_verb_ctx_table[MAX_VERBS_CONTEXTS];
static int g_verb_ctx_count = 0;
static pthread_mutex_t g_verb_ctx_mutex = PTHREAD_MUTEX_INITIALIZER;

/* 静态初始化标志 */
static pthread_once_t hooks_init_once = PTHREAD_ONCE_INIT;

/* eBPF初始化状态 */
static int ebpf_initialized = 0;
static int tenant_initialized = 0;

/* Opt-in accounting trace for diagnosing the QP ledger drift.  This is only
 * compiled into a dedicated diagnostic build and does not alter admission or
 * release behavior. */
#ifdef MTRDMA_ACCOUNTING_TRACE
static __thread struct ibv_qp *g_trace_qp_handle;

static uint64_t qp_trace_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int qp_trace_count(uint32_t tenant_id) {
    tenant_resource_usage_t usage;
    if (tenant_get_resource_usage(tenant_id, &usage) != 0) return -1;
    return usage.qp_count;
}

static void qp_trace_event(const char *event, struct ibv_qp *qp,
                           uint32_t tenant_id, int delta, int qp_count) {
    fprintf(stderr,
            "[QPTRACE] ts_ns=%" PRIu64 " pid=%ld tid=%lu event=%s handle=%p tenant=%u delta=%d qp_count=%d\n",
            qp_trace_now_ns(), (long)getpid(), (unsigned long)pthread_self(),
            event, (void *)qp, tenant_id, delta, qp_count);
    fflush(stderr);
}
#else
#define qp_trace_count(tenant_id) (-1)
#define qp_trace_event(event, qp, tenant_id, delta, qp_count) ((void)0)
#endif

/* MR操作速率限制状态 */
static pthread_mutex_t mr_rate_limit_mutex = PTHREAD_MUTEX_INITIALIZER;
static uint64_t mr_op_count_in_window = 0;
static struct timespec mr_rate_window_start = {0, 0};

/* 获取当前时间（毫秒） */
static uint64_t get_time_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* 检查并更新MR操作速率限制
 * 返回值：true - 允许操作，false - 超出速率限制
 */
static bool check_mr_rate_limit(void) {
    intercept_config_t config;
    rdma_intercept_get_config(&config);
    
    /* 如果未启用速率限制，直接允许 */
    if (!config.enable_mr_rate_limit || config.max_mr_ops_per_sec == 0) {
        return true;
    }
    
    pthread_mutex_lock(&mr_rate_limit_mutex);
    
    uint64_t current_time = get_time_ms();
    uint32_t window_ms = config.mr_rate_limit_window_ms > 0 ? 
                         config.mr_rate_limit_window_ms : 1000; // 默认1秒窗口
    
    /* 检查是否需要重置窗口 */
    if (mr_rate_window_start.tv_sec == 0 && mr_rate_window_start.tv_nsec == 0) {
        /* 首次初始化 */
        clock_gettime(CLOCK_MONOTONIC, &mr_rate_window_start);
        mr_op_count_in_window = 0;
    } else {
        uint64_t window_start_ms = (uint64_t)mr_rate_window_start.tv_sec * 1000 + 
                                   mr_rate_window_start.tv_nsec / 1000000;
        if (current_time - window_start_ms >= window_ms) {
            /* 窗口过期，重置 */
            clock_gettime(CLOCK_MONOTONIC, &mr_rate_window_start);
            mr_op_count_in_window = 0;
        }
    }
    
    /* 计算窗口内允许的最大操作数 */
    uint64_t max_ops_in_window = (uint64_t)config.max_mr_ops_per_sec * window_ms / 1000;
    if (max_ops_in_window < 1) max_ops_in_window = 1;
    
    /* 检查是否超出限制 */
    bool allowed = (mr_op_count_in_window < max_ops_in_window);
    
    if (allowed) {
        mr_op_count_in_window++;
    } else {
        DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] MR rate limit exceeded: %lu ops in window, max=%lu\n",
                      mr_op_count_in_window, max_ops_in_window);
    }
    
    pthread_mutex_unlock(&mr_rate_limit_mutex);
    
    return allowed;
}

/* 通过共享内存获取全局资源使用情况 */
static int get_global_resources_via_shared_memory(resource_usage_t *usage)
{
    if (!usage) {
        return -1;
    }
    
    int result = shm_get_global_resources(usage);
    if (result == 0) {
        DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] 从共享内存获取全局资源: QP=%d, MR=%d\n", 
                usage->qp_count, usage->mr_count);
    } else {
        memset(usage, 0, sizeof(resource_usage_t));
    }
    
    return result;
}

/* 获取进程的租户ID */
/* ===== [ZC-PACE v4] shared deregistration pacing ======================
 * One 8-byte atomic reservation slot per tenant in /dev/shm.  All processes
 * of a tenant map the same file, so the configured rate is tenant-wide.
 * The slot reserves a future execution time; CAS loses retry rather than
 * over-issuing.  A late caller inherits the previous reservation + interval.
 * Only deregistration is paced; registration remains subject to admission.
 * ==================================================================== */
static uint32_t get_current_tenant_id(void);
static _Atomic uint64_t *g_pace_slot_ptr = NULL;
static uint64_t g_pace_interval_ns = 0;
static uint64_t g_pace_min_interval_ns = 0;
static int g_pace_reg = 0;
static int g_pace_dereg = 0;
static int g_pace_adaptive = 0;
static uint32_t g_pace_u_low_pct = 70;
static uint32_t g_pace_u_high_pct = 90;
static uint32_t g_pace_tenant_id = 0;
static uint32_t g_pace_mr_cap = 0;
static int g_coord_reg_bp = 0;
static uint32_t g_coord_soft_pct = 80;
static int g_fair_admit = 0;
static int g_behavior_admit = 0;
static double g_ewma_win_s = 0.200;
static double g_ewma_thresh_ops = 50.0;
static __thread double g_ewma_dereg_rate = 0.0;
static __thread uint64_t g_ewma_last_ns = 0;

static inline double zc_ewma_decay(double dt_s, double w_s) {
    if (dt_s <= 0.0) return 1.0;
    double x = dt_s / w_s;
    return 1.0 / (1.0 + x + 0.5 * x * x);
}

static uint64_t zc_mono_ns(void);
static void zc_ewma_on_dereg(void) {
    if (!g_behavior_admit) return;
    uint64_t now = zc_mono_ns();
    if (g_ewma_last_ns != 0 && now > g_ewma_last_ns) {
        double dt_s = (double)(now - g_ewma_last_ns) * 1e-9;
        g_ewma_dereg_rate *= zc_ewma_decay(dt_s, g_ewma_win_s);
    }
    g_ewma_dereg_rate += (1.0 / g_ewma_win_s);
    g_ewma_last_ns = now;
}

static double zc_ewma_get_rate(void) {
    uint64_t now = zc_mono_ns();
    if (g_ewma_last_ns != 0 && now > g_ewma_last_ns) {
        double dt_s = (double)(now - g_ewma_last_ns) * 1e-9;
        g_ewma_dereg_rate *= zc_ewma_decay(dt_s, g_ewma_win_s);
        g_ewma_last_ns = now;
    }
    double r = g_ewma_dereg_rate;
    return r;
}
static pthread_once_t g_pace_once = PTHREAD_ONCE_INIT;

static uint64_t zc_mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static void zc_pace_init(void) {
    const char *mode = getenv("RDMA_INTERCEPT_PACE_MODE");
    const char *text = getenv("RDMA_INTERCEPT_PACE_OPS");
    if (!text || !*text) text = getenv("RDMA_INTERCEPT_DEREG_PACE_OPS");
    unsigned long rate = text ? strtoul(text, NULL, 10) : 0;
    uint32_t tenant = get_current_tenant_id();
    if (!tenant) return;
    // Admission classifiers also operate without a pacing clock.
    if (rate) {
        if (!mode || !*mode || strcmp(mode, "dereg") == 0) {
            g_pace_dereg = 1;
        } else if (strcmp(mode, "reg") == 0) {
            g_pace_reg = 1;
        } else if (strcmp(mode, "joint") == 0) {
            g_pace_reg = 1;
            g_pace_dereg = 1;
        } else {
            return;
        }
        char path[128];
        snprintf(path, sizeof(path), "/dev/shm/mtrdma_pace_%u", tenant);
        int fd = open(path, O_RDWR | O_CREAT, 0666);
        if (fd < 0) return;
        if (ftruncate(fd, sizeof(uint64_t)) != 0) { close(fd); return; }
        void *m = mmap(NULL, sizeof(uint64_t), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        close(fd);
        if (m == MAP_FAILED) return;
        g_pace_slot_ptr = (_Atomic uint64_t *)m;
        g_pace_interval_ns = 1000000000ull / rate;
        if (!g_pace_interval_ns) g_pace_interval_ns = 1;
        g_pace_tenant_id = tenant;

        const char *adap = getenv("RDMA_INTERCEPT_PACE_ADAPTIVE");
        if (adap && atoi(adap) > 0) {
            g_pace_adaptive = 1;
            const char *max_s = getenv("RDMA_INTERCEPT_PACE_MAX_OPS");
            unsigned long max_rate = (max_s && *max_s) ? strtoul(max_s, NULL, 10) : (rate * 10);
            if (max_rate < rate) max_rate = rate;
            g_pace_min_interval_ns = 1000000000ull / max_rate;
            if (!g_pace_min_interval_ns) g_pace_min_interval_ns = 1;
            const char *ul = getenv("RDMA_INTERCEPT_PACE_U_LOW");
            const char *uh = getenv("RDMA_INTERCEPT_PACE_U_HIGH");
            if (ul && *ul) g_pace_u_low_pct = (uint32_t)atoi(ul);
            if (uh && *uh) g_pace_u_high_pct = (uint32_t)atoi(uh);
            if (g_pace_u_high_pct <= g_pace_u_low_pct) g_pace_u_high_pct = g_pace_u_low_pct + 1;
            tenant_quota_t q;
            if (tenant_policy_get_quota(tenant, &q) == 0) {
                g_pace_mr_cap = q.max_mr_per_tenant;
            }
        }
    }
    const char *sp_all = getenv("RDMA_INTERCEPT_COORD_SOFT_PCT");
    if (sp_all && *sp_all) g_coord_soft_pct = (uint32_t)atoi(sp_all);
    const char *fa = getenv("RDMA_INTERCEPT_FAIR_ADMIT");
    if (fa && atoi(fa) > 0) {
        g_fair_admit = 1;
        if (!g_pace_mr_cap) {
            tenant_quota_t q;
            if (tenant_policy_get_quota(tenant, &q) == 0) g_pace_mr_cap = q.max_mr_per_tenant;
        }
    }
    const char *ba = getenv("RDMA_INTERCEPT_BEHAVIOR_ADMIT");
    if (ba && atoi(ba) > 0) {
        g_behavior_admit = 1;
        const char *ws = getenv("RDMA_INTERCEPT_EWMA_WIN_MS");
        if (ws && atof(ws) > 0.0) g_ewma_win_s = atof(ws) * 1e-3;
        const char *th = getenv("RDMA_INTERCEPT_EWMA_DEREG_THRESH");
        if (th && atof(th) > 0.0) g_ewma_thresh_ops = atof(th);
        if (!g_pace_mr_cap) {
            tenant_quota_t q;
            if (tenant_policy_get_quota(tenant, &q) == 0) g_pace_mr_cap = q.max_mr_per_tenant;
        }
    }
    const char *bp = getenv("RDMA_INTERCEPT_COORD_REG_BP");
    if (bp && atoi(bp) > 0) {
        g_coord_reg_bp = 1;
        const char *sp = getenv("RDMA_INTERCEPT_COORD_SOFT_PCT");
        if (sp && *sp) g_coord_soft_pct = (uint32_t)atoi(sp);
        if (!g_pace_mr_cap) {
            tenant_quota_t q;
            if (tenant_policy_get_quota(tenant, &q) == 0) g_pace_mr_cap = q.max_mr_per_tenant;
        }
    }
}

static inline uint64_t zc_effective_interval_ns(bool is_dereg) {
    uint64_t base_ns = g_pace_interval_ns;
    if ((!is_dereg && !g_coord_reg_bp) || !g_pace_adaptive || !g_pace_min_interval_ns || g_pace_min_interval_ns >= base_ns) {
        return base_ns;
    }
    uint32_t cap = g_pace_mr_cap;
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    if (!shm || g_pace_tenant_id >= MAX_TENANTS) return base_ns;
    if (cap == 0) {
        cap = __atomic_load_n(&shm->tenants[g_pace_tenant_id].quota.max_mr_per_tenant, __ATOMIC_RELAXED);
        if (cap == 0) return base_ns;
    }
    int cur = __atomic_load_n(&shm->tenants[g_pace_tenant_id].usage.mr_count, __ATOMIC_RELAXED);
    if (cur <= 0) return base_ns;
    uint64_t util_pct = ((uint64_t)cur * 100ull) / (uint64_t)cap;
    if (util_pct <= g_pace_u_low_pct) return base_ns;
    if (util_pct >= g_pace_u_high_pct) return g_pace_min_interval_ns;
    uint64_t span_pct = g_pace_u_high_pct - g_pace_u_low_pct;
    uint64_t pos_pct = util_pct - g_pace_u_low_pct;
    uint64_t r_base = 1000000000ull / base_ns;
    uint64_t r_max = 1000000000ull / g_pace_min_interval_ns;
    uint64_t r_eff = r_base + ((r_max - r_base) * pos_pct) / span_pct;
    if (r_eff == 0) return base_ns;
    uint64_t eff_ns = 1000000000ull / r_eff;
    return eff_ns ? eff_ns : 1;
}

static void pace_mr_op(bool is_dereg) {
    pthread_once(&g_pace_once, zc_pace_init);
    int reg_bp_active = 0;
    if (!is_dereg && g_coord_reg_bp && g_pace_slot_ptr && g_pace_interval_ns) {
        tenant_shared_memory_t *shm = tenant_shm_get_ptr();
        uint32_t cap = g_pace_mr_cap;
        if (shm && g_pace_tenant_id < MAX_TENANTS) {
            if (cap == 0) cap = __atomic_load_n(&shm->tenants[g_pace_tenant_id].quota.max_mr_per_tenant, __ATOMIC_RELAXED);
            int cur = __atomic_load_n(&shm->tenants[g_pace_tenant_id].usage.mr_count, __ATOMIC_RELAXED);
            if (cap > 0 && cur > 0 && (((uint64_t)cur * 100ull) / (uint64_t)cap) >= g_coord_soft_pct) {
                reg_bp_active = 1;
            }
        }
    }
    if (is_dereg ? !g_pace_dereg : (!g_pace_reg && !reg_bp_active)) return;
    if (!g_pace_slot_ptr || !g_pace_interval_ns) return;
    uint64_t interval_ns = zc_effective_interval_ns(is_dereg);
    uint64_t now = zc_mono_ns();
    uint64_t prev = atomic_load_explicit(g_pace_slot_ptr, memory_order_relaxed);
    for (;;) {
        uint64_t slot = (prev + interval_ns <= now)
                            ? now + interval_ns
                            : prev + interval_ns;
        if (atomic_compare_exchange_weak_explicit(g_pace_slot_ptr, &prev, slot,
                memory_order_relaxed, memory_order_relaxed)) {
            if (slot > now) {
                struct timespec req = { .tv_sec = (time_t)((slot - now) / 1000000000ull),
                                        .tv_nsec = (long)((slot - now) % 1000000000ull) };
                while (nanosleep(&req, &req) != 0 && errno == EINTR) {}
            }
            return;
        }
    }
}
/* ===== [ZC-PACE v4] end ============================================= */

/* ===== [ZC-FASTPATH v3] ================================================= */static atomic_int g_zc_fastpath = -1;
static atomic_int g_zc_pass = -1;
static atomic_int g_zc_lat = -1;
static atomic_int g_zc_stats = -1;
static atomic_ulong g_zc_tid_calls, g_zc_tid_hits, g_zc_gen_invalid;
static atomic_ulong g_zc_snap_skipped, g_zc_snap_refresh;
static atomic_ulong g_zc_pass_reg, g_zc_pass_dereg;
static atomic_ulong g_zc_reg_ok, g_zc_reg_fail, g_zc_dereg_ok, g_zc_dereg_fail;
extern unsigned long mtrdma_binding_client_epoch(void);
static uint32_t get_current_tenant_id_impl(void);
static void update_current_process_resource_snapshot_impl(void);

/* latency histograms: bucket b covers ns in [1000<<b, 1000<<(b+1)) */
#define ZC_LAT_BUCKETS 48
static atomic_ulong zc_lat_reg[ZC_LAT_BUCKETS], zc_lat_dereg[ZC_LAT_BUCKETS];

static int zc_flag(const char *name) {
    const char *e = getenv(name);
    return (e && *e && strcmp(e, "0") != 0) ? 1 : 0;
}
static int zc_fastpath_enabled(void) {
    int v = atomic_load_explicit(&g_zc_fastpath, memory_order_relaxed);
    if (v < 0) { v = zc_flag("RDMA_INTERCEPT_FASTPATH"); atomic_store_explicit(&g_zc_fastpath, v, memory_order_relaxed); }
    return v;
}
static int zc_pass_enabled(void) {
    int v = atomic_load_explicit(&g_zc_pass, memory_order_relaxed);
    if (v < 0) { v = zc_flag("RDMA_INTERCEPT_PASSTHROUGH"); atomic_store_explicit(&g_zc_pass, v, memory_order_relaxed); }
    return v;
}
static int zc_lat_enabled(void) {
    int v = atomic_load_explicit(&g_zc_lat, memory_order_relaxed);
    if (v < 0) { v = zc_flag("RDMA_INTERCEPT_LATENCY"); atomic_store_explicit(&g_zc_lat, v, memory_order_relaxed); }
    return v;
}
static int zc_stats_enabled(void) {
    int v = atomic_load_explicit(&g_zc_stats, memory_order_relaxed);
    if (v < 0) { v = zc_flag("RDMA_INTERCEPT_STATS"); atomic_store_explicit(&g_zc_stats, v, memory_order_relaxed); }
    return v;
}
static inline void zc_lat_record(atomic_ulong *h, uint64_t ns) {
    int b = 0;
    uint64_t v = ns;
    while (v > 1000 && b < ZC_LAT_BUCKETS - 1) { v >>= 1; b++; }
    atomic_fetch_add_explicit(&h[b], 1, memory_order_relaxed);
}
static inline uint64_t zc_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

__attribute__((destructor)) static void zc_fastpath_stats(void) {
    fprintf(stderr, "[ZC-MR-STATS] reg_ok=%lu reg_fail=%lu dereg_ok=%lu dereg_fail=%lu\n",
            atomic_load_explicit(&g_zc_reg_ok, memory_order_relaxed),
            atomic_load_explicit(&g_zc_reg_fail, memory_order_relaxed),
            atomic_load_explicit(&g_zc_dereg_ok, memory_order_relaxed),
            atomic_load_explicit(&g_zc_dereg_fail, memory_order_relaxed));
    fprintf(stderr, "[ZC-FASTPATH-STATS] tid_calls=%lu tid_hits=%lu gen_invalid=%lu snap_skip=%lu snap_refresh=%lu pass_reg=%lu pass_dereg=%lu\n",
            atomic_load_explicit(&g_zc_tid_calls, memory_order_relaxed),
            atomic_load_explicit(&g_zc_tid_hits, memory_order_relaxed),
            atomic_load_explicit(&g_zc_gen_invalid, memory_order_relaxed),
            atomic_load_explicit(&g_zc_snap_skipped, memory_order_relaxed),
            atomic_load_explicit(&g_zc_snap_refresh, memory_order_relaxed),
            atomic_load_explicit(&g_zc_pass_reg, memory_order_relaxed),
            atomic_load_explicit(&g_zc_pass_dereg, memory_order_relaxed));
    for (int which = 0; which < 2; which++) {
        atomic_ulong *h = which ? zc_lat_dereg : zc_lat_reg;
        unsigned long tot = 0;
        for (int b = 0; b < ZC_LAT_BUCKETS; b++) tot += atomic_load_explicit(&h[b], memory_order_relaxed);
        if (!tot) continue;
        fprintf(stderr, "[ZC-LAT-%s] total=%lu buckets=", which ? "DEREG" : "REG", tot);
        for (int b = 0; b < ZC_LAT_BUCKETS; b++) {
            unsigned long c = atomic_load_explicit(&h[b], memory_order_relaxed);
            if (c) fprintf(stderr, "%d:%lu ", b, c);
        }
        fprintf(stderr, "\n");
    }
}

/* identity cache: per-thread (no sharing), validated by pid + binding seqlock epoch */
static uint32_t get_current_tenant_id(void) {
    static __thread pid_t zc_pid;
    static __thread unsigned long zc_epoch;
    static __thread uint32_t zc_tid;
    static __thread int zc_ok;
    if (zc_fastpath_enabled()) {
        pid_t pid = getpid();
        if (zc_ok && pid == zc_pid) {
            unsigned long ep = mtrdma_binding_client_epoch();
            if (ep == zc_epoch && !(ep & 1UL)) {
                if (zc_stats_enabled()) atomic_fetch_add_explicit(&g_zc_tid_hits, 1, memory_order_relaxed);
                return zc_tid;
            }
            if (zc_stats_enabled()) atomic_fetch_add_explicit(&g_zc_gen_invalid, 1, memory_order_relaxed);
        }
        if (zc_stats_enabled()) atomic_fetch_add_explicit(&g_zc_tid_calls, 1, memory_order_relaxed);
        unsigned long e1 = mtrdma_binding_client_epoch();
        if (e1 & 1UL) return get_current_tenant_id_impl(); /* writer active: resolve uncached */
        uint32_t t = get_current_tenant_id_impl();
        unsigned long e2 = mtrdma_binding_client_epoch();
        /* Never cache a zero tenant id: a transient registration miss must
         * keep resolving against the daemon on every call, not stick. */
        if (t != 0 && e1 == e2 && !(e2 & 1UL)) { zc_pid = pid; zc_tid = t; zc_epoch = e2; zc_ok = 1; }
        return t;
    }
    if (zc_stats_enabled()) atomic_fetch_add_explicit(&g_zc_tid_calls, 1, memory_order_relaxed);
    return get_current_tenant_id_impl();
}

static void update_current_process_resource_snapshot(void) {
    if (zc_fastpath_enabled()) {
        static __thread struct timespec zc_last;
        static __thread int zc_have;
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (zc_have &&
            (now.tv_sec - zc_last.tv_sec) * 1000 + (now.tv_nsec - zc_last.tv_nsec) / 1000000 < 20) {
            if (zc_stats_enabled()) atomic_fetch_add_explicit(&g_zc_snap_skipped, 1, memory_order_relaxed);
            return;
        }
        zc_last = now; zc_have = 1;
        if (zc_stats_enabled()) atomic_fetch_add_explicit(&g_zc_snap_refresh, 1, memory_order_relaxed);
    }
    update_current_process_resource_snapshot_impl();
}
/* ===== [ZC-FASTPATH v3] end ============================================ */

static uint32_t get_current_tenant_id_impl(void) {
    if (!tenant_initialized) {
        return 0;
    }

    /* Never trust RDMA_TENANT_ID: the daemon derives identity from kernel
     * credentials, cgroup membership and /proc start_time. */
    uint32_t bound_id = 0;
    if (mtrdma_binding_current_identity(&bound_id, NULL, NULL) == 0)
        return bound_id;
    return 0;
}

/* Process-local in-flight state, protected by resource_mutex. */
static uint32_t g_mr_inflight_count = 0;
static uint64_t g_mr_inflight_bytes = 0;
static uint32_t g_qp_inflight_count = 0;
/* MR counters are independent of QP/CQ/PD counters.  Atomics avoid putting
 * every MR provider call through the process-wide resource mutex. */
static atomic_uint g_fast_mr_count = 0;
static atomic_ulong g_fast_mr_bytes = 0;
static atomic_uint g_fast_mr_inflight = 0;
static atomic_ulong g_fast_mr_inflight_bytes = 0;
static void fast_mr_add_count(long delta) {
    if (delta > 0) atomic_fetch_add_explicit(&g_fast_mr_count, 1, memory_order_relaxed);
    else {
        uint32_t old = atomic_load_explicit(&g_fast_mr_count, memory_order_relaxed);
        while (old && !atomic_compare_exchange_weak_explicit(&g_fast_mr_count, &old, old - 1,
                memory_order_relaxed, memory_order_relaxed)) {}
    }
}
static void fast_mr_add_bytes(uint64_t length, bool add) {
    if (add) atomic_fetch_add_explicit(&g_fast_mr_bytes, length, memory_order_relaxed);
    else {
        uint64_t old = atomic_load_explicit(&g_fast_mr_bytes, memory_order_relaxed);
        while (old && !atomic_compare_exchange_weak_explicit(&g_fast_mr_bytes, &old,
                old >= length ? old - length : 0, memory_order_relaxed, memory_order_relaxed)) {}
    }
}
static void fast_mr_add_inflight(uint64_t length, bool add) {
    if (add) {
        atomic_fetch_add_explicit(&g_fast_mr_inflight, 1, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_fast_mr_inflight_bytes, length, memory_order_relaxed);
    } else {
        uint32_t old = atomic_load_explicit(&g_fast_mr_inflight, memory_order_relaxed);
        while (old && !atomic_compare_exchange_weak_explicit(&g_fast_mr_inflight, &old, old - 1,
                memory_order_relaxed, memory_order_relaxed)) {}
        uint64_t oldb = atomic_load_explicit(&g_fast_mr_inflight_bytes, memory_order_relaxed);
        while (oldb && !atomic_compare_exchange_weak_explicit(&g_fast_mr_inflight_bytes, &oldb,
                oldb >= length ? oldb - length : 0, memory_order_relaxed, memory_order_relaxed)) {}
    }
}

/* Diagnostic builds only: emulate failures without changing the provider. */
static int lifecycle_fault(const char *point) {
#ifdef MTRDMA_FAULT_INJECTION
    const char *p = getenv("MTRDMA_FAULTS");
    size_t n = strlen(point);
    while (p && *p) {
        const char *end = strchr(p, ',');
        size_t len = end ? (size_t)(end - p) : strlen(p);
        if (len == n && !memcmp(p, point, n)) { errno = EIO; return 1; }
        p = end ? end + 1 : NULL;
    }
#else
    (void)point;
#endif
    return 0;
}

static void lifecycle_stop(const char *point) {
    if (lifecycle_fault(point)) {
        fprintf(stderr, "[LIFECYCLE_FAULT] pid=%ld stopped=%s\n", (long)getpid(), point);
        fflush(stderr);
        raise(SIGSTOP);
    }
}

static int lifecycle_destroy_qp(struct ibv_qp *qp, int cleanup) {
    if (lifecycle_fault(cleanup ? "qp_cleanup" : "qp_destroy")) {
        errno = EBUSY;
        return EBUSY;
    }
    return real_ibv_destroy_qp(qp);
}

static int lifecycle_dereg_mr(struct ibv_mr *mr, int cleanup) {
    if (lifecycle_fault(cleanup ? "mr_cleanup" : "mr_destroy")) {
        errno = EBUSY;
        return EBUSY;
    }
    return real_ibv_dereg_mr(mr);
}

/* Test-only controlled window: the tenant QP charge exists, but the provider
 * has not yet created a kernel object. Never enable this in production. */
static void test_qp_pre_provider_delay(void) {
#ifdef MTRDMA_FAULT_INJECTION
    const char *delay_text = getenv("MTRDMA_TEST_QP_PRE_PROVIDER_DELAY_MS");
    if (!delay_text || !delay_text[0]) return;
    char *delay_end = NULL;
    unsigned long delay_ms = strtoul(delay_text, &delay_end, 10);
    if (delay_end && *delay_end == '\0' && delay_ms > 0 && delay_ms <= 10000)
        usleep((useconds_t)delay_ms * 1000U);
#endif
}

static void update_current_process_resource_snapshot_impl(void) {
    uint32_t tenant_id;
    pid_t pid;
    uint64_t start_time;
    resource_usage_t usage = {0};
    int identity_result = mtrdma_binding_current_identity(&tenant_id, &pid, &start_time);
    if (getenv("MTRDMA_GC_DIAG"))
        fprintf(stderr, "[PROC_TRACK] identity_result=%d pid=%ld tenant=%u start=%llu\n",
                identity_result, identity_result == 0 ? (long)pid : (long)getpid(),
                identity_result == 0 ? tenant_id : 0,
                (unsigned long long)(identity_result == 0 ? start_time : 0));
    if (identity_result != 0)
        return;
    /* Never block an admission/provider call on a process-local snapshot
     * refresh: if another thread holds resource_mutex, skip this refresh and
     * let the next operation (or the 20 ms fastpath window) publish it. */
    if (pthread_mutex_trylock(&g_intercept_state.resource_mutex) != 0) {
        if (getenv("MTRDMA_GC_DIAG"))
            fprintf(stderr, "[PROC_TRACK] skip snapshot busy pid=%ld tenant=%u\n",
                    (long)pid, tenant_id);
        return;
    }
    usage.qp_count = g_intercept_state.qp_count;
    usage.mr_count = (int)atomic_load_explicit(&g_fast_mr_count, memory_order_relaxed);
    usage.memory_used = atomic_load_explicit(&g_fast_mr_bytes, memory_order_relaxed);
    usage.mr_inflight_count = atomic_load_explicit(&g_fast_mr_inflight, memory_order_relaxed);
    usage.mr_inflight_bytes = atomic_load_explicit(&g_fast_mr_inflight_bytes, memory_order_relaxed);
    usage.qp_inflight_count = g_qp_inflight_count;
    pthread_mutex_unlock(&g_intercept_state.resource_mutex);
    int update_result = shm_update_process_resources_identity(pid, start_time, &usage);
    if (getenv("MTRDMA_GC_DIAG"))
        fprintf(stderr, "[PROC_TRACK] update_result=%d pid=%ld start=%llu qp=%d qp_inflight=%u mr=%d bytes=%llu inflight=%u inflight_bytes=%llu\n",
                update_result, (long)pid, (unsigned long long)start_time,
                usage.qp_count, usage.qp_inflight_count,
                usage.mr_count, (unsigned long long)usage.memory_used,
                usage.mr_inflight_count, (unsigned long long)usage.mr_inflight_bytes);
    if (update_result != 0)
        DEBUG_FPRINTF(stderr,
                      "[RDMA_HOOKS_TENANT] process resource snapshot failed pid=%ld tenant=%u\n",
                      (long)pid, tenant_id);
}

/* 初始化函数指针 */
static void init_function_pointers(void) {
    init_if_needed();
    
    void *libibverbs = dlopen("libibverbs.so", RTLD_LAZY);
    if (!libibverbs) {
        DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] Failed to open libibverbs.so: %s\n", dlerror());
        return;
    }
    
    dlerror();
    
    real_ibv_create_qp = (ibv_create_qp_fn)dlsym(libibverbs, "ibv_create_qp");
    real_ibv_destroy_qp = (ibv_destroy_qp_fn)dlsym(libibverbs, "ibv_destroy_qp");
    real_ibv_create_cq = (ibv_create_cq_fn)dlsym(libibverbs, "ibv_create_cq");
    real_ibv_destroy_cq = (ibv_destroy_cq_fn)dlsym(libibverbs, "ibv_destroy_cq");
    real_ibv_alloc_pd = (ibv_alloc_pd_fn)dlsym(libibverbs, "ibv_alloc_pd");
    real_ibv_dealloc_pd = (ibv_dealloc_pd_fn)dlsym(libibverbs, "ibv_dealloc_pd");
    real_ibv_dereg_mr = (ibv_dereg_mr_fn)dlsym(libibverbs, "ibv_dereg_mr");
    real_ibv_reg_mr = (ibv_reg_mr_fn)dlsym(libibverbs, "ibv_reg_mr");
    real_ibv_reg_mr_iova2 = (ibv_reg_mr_iova2_fn)dlsym(libibverbs, "ibv_reg_mr_iova2");
    
    real_ibv_open_device = (ibv_open_device_fn)dlsym(libibverbs, "ibv_open_device");
    if (!real_ibv_open_device) {
        DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] Warning: could not find ibv_open_device\n");
    }
    
    DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] Function pointers initialized\n");
    
    /* 初始化eBPF监控 */
    int ebpf_err = ebpf_monitor_init();
    if (ebpf_err) {
        DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] eBPF monitor init warning: %d\n", ebpf_err);
        ebpf_initialized = 0;
    } else {
        DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] eBPF monitor initialized\n");
        ebpf_initialized = 1;
    }
    
    /* 初始化租户共享内存 */
    if (tenant_shm_init() == 0) {
        DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] Tenant shared memory initialized\n");
        tenant_initialized = 1;
    } else {
        DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] Tenant shared memory init warning\n");
        tenant_initialized = 0;
    }
    
    if (mtrdma_binding_client_init() < 0 || mtrdma_binding_register_current() < 0)
        DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] identity registration failed; operations fail closed\n");
    
}

/* 更新租户资源计数 */
static void update_tenant_resource_count(uint32_t tenant_id, int resource_type, int delta) {
    if (tenant_id == 0 || !tenant_initialized) {
        return;
    }
    tenant_adjust_resource_count(tenant_id, resource_type, delta);
}

/* 检查并原子分配QP（检查+递增在同一锁内完成） */
static bool check_tenant_qp_limit(uint32_t tenant_id) {
    if (tenant_id == 0 || !tenant_initialized) {
        if (mtrdma_binding_mode_enabled()) {
            errno = EPERM;
            return false;
        }
        return true; // 默认租户，不限制
    }

    return tenant_try_allocate_qp(tenant_id);
}

/* Atomically reserve both the MR slot and its bytes before entering the provider. */
static inline bool check_tenant_mr_limit_inline(uint32_t tenant_id, size_t length) {
    DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] DEBUG MR: tenant_id=%u, tenant_initialized=%d\n",
            tenant_id, tenant_initialized);

    if (tenant_id == 0 || !tenant_initialized) {
        if (mtrdma_binding_mode_enabled()) {
            errno = EPERM;
            return false;
        }
        DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] DEBUG MR: allowing (default tenant or not initialized)\n");
        return true;
    }

    return tenant_try_allocate_mr(tenant_id, (uint64_t)length);
}

/* 检查QP创建是否符合资源限制（无副作用：不修改任何计数） */
static bool check_qp_creation_restrictions(struct ibv_pd *pd, struct ibv_qp_init_attr *qp_init_attr) {
    (void)pd;

    /* Enforce WQE depth on the tenant path as well as the generic path. */
    if (qp_init_attr->cap.max_send_wr > g_intercept_state.config.max_send_wr_limit ||
        qp_init_attr->cap.max_recv_wr > g_intercept_state.config.max_recv_wr_limit) {
        DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] QP creation denied: WR depth exceeds configured limit\n");
        errno = EPERM;
        return false;
    }
    
    DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] DEBUG: enable_qp_control=%d, enable_intercept=%d\n", 
            g_intercept_state.config.enable_qp_control, g_intercept_state.config.enable_intercept);
    
    if (!g_intercept_state.config.enable_qp_control) {
        DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] DEBUG: QP control disabled, skipping checks\n");
        return true;
    }
    
    /* 检查QP类型限制 */
    switch (qp_init_attr->qp_type) {
        case IBV_QPT_RC:
            if (!g_intercept_state.config.allow_rc_qp) {
                DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] RC QP creation denied\n");
                return false;
            }
            break;
        case IBV_QPT_UC:
            if (!g_intercept_state.config.allow_uc_qp) {
                DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] UC QP creation denied\n");
                return false;
            }
            break;
        case IBV_QPT_UD:
            if (!g_intercept_state.config.allow_ud_qp) {
                DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] UD QP creation denied\n");
                return false;
            }
            break;
        default:
            break;
    }
    
    /* Process-local counter: never read the shared process snapshot on the
     * admission path. */
    pthread_mutex_lock(&g_intercept_state.resource_mutex);
    uint32_t effective_qp_count =
        g_intercept_state.qp_count > 0 ? (uint32_t)g_intercept_state.qp_count : 0;
    pthread_mutex_unlock(&g_intercept_state.resource_mutex);
    if ((effective_qp_count + 1) > g_intercept_state.config.max_qp_per_process) {
        DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] QP creation denied: per-process limit\n");
        return false;
    }
    
    /* 检查全局限制 */
    resource_usage_t global_usage;
    int global_err = get_global_resources_via_shared_memory(&global_usage);
    if (global_err == 0) {
        if ((uint32_t)global_usage.qp_count >= g_intercept_state.config.max_global_qp) {
            DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] QP creation denied: global limit\n");
            return false;
        }
    }
    
    return true;
}

static pthread_mutex_t g_bundle_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_bundle_state = 0; /* 0=uninit, 1=active, -1=disabled, -2=denied */
static tenant_bundle_req_t g_bundle_credit = {0};

static int enforce_cq_pd_enabled(void) {
    const char *v = getenv("MTRDMA_ENFORCE_CQ_PD");
    return v && strcmp(v, "1") == 0;
}

/* Returns: 1=consumed from bundle credit, 0=no bundle / credit exhausted, -1=bundle denied */
static int bundle_check_and_consume(uint32_t tenant_id, int kind, uint64_t bytes) {
    if (tenant_id == 0 || !tenant_initialized) return 0;
    pthread_mutex_lock(&g_bundle_lock);
    if (g_bundle_state == 0) {
        const char *spec = getenv("MTRDMA_BUNDLE_INIT");
        if (!spec || !spec[0]) {
            g_bundle_state = -1;
        } else {
            tenant_bundle_req_t req = {0};
            if (sscanf(spec, "qp=%u,cq=%u,mr=%u,pd=%u,mem=%llu",
                       &req.qp, &req.cq, &req.mr, &req.pd,
                       (unsigned long long *)&req.mem_bytes) == 5 ||
                sscanf(spec, "%u,%u,%u,%u,%llu",
                       &req.qp, &req.cq, &req.mr, &req.pd,
                       (unsigned long long *)&req.mem_bytes) == 5) {
                if (tenant_try_allocate_bundle(tenant_id, &req)) {
                    g_bundle_credit = req;
                    g_bundle_state = 1;
                    fprintf(stderr, "[BUNDLE] reserved tenant=%u qp=%u cq=%u mr=%u pd=%u mem=%llu\n",
                            tenant_id, req.qp, req.cq, req.mr, req.pd,
                            (unsigned long long)req.mem_bytes);
                } else {
                    g_bundle_state = -2;
                    fprintf(stderr, "[BUNDLE] denied tenant=%u qp=%u cq=%u mr=%u pd=%u mem=%llu\n",
                            tenant_id, req.qp, req.cq, req.mr, req.pd,
                            (unsigned long long)req.mem_bytes);
                }
            } else {
                g_bundle_state = -1;
            }
        }
    }
    if (g_bundle_state == -2) {
        pthread_mutex_unlock(&g_bundle_lock);
        return -1;
    }
    int consumed = 0;
    if (g_bundle_state == 1) {
        if (kind == 0 && g_bundle_credit.qp > 0) {
            g_bundle_credit.qp--;
            consumed = 1;
        } else if (kind == 1 && g_bundle_credit.mr > 0 && g_bundle_credit.mem_bytes >= bytes) {
            g_bundle_credit.mr--;
            g_bundle_credit.mem_bytes -= bytes;
            consumed = 1;
        } else if (kind == 3 && g_bundle_credit.cq > 0) {
            g_bundle_credit.cq--;
            consumed = 1;
        } else if (kind == 4 && g_bundle_credit.pd > 0) {
            g_bundle_credit.pd--;
            consumed = 1;
        }
    }
    pthread_mutex_unlock(&g_bundle_lock);
    return consumed;
}

/* Complete or release a QP reservation after the provider returns. The total
 * charge is installed before this function; only the in-flight portion changes
 * on success. A commit failure destroys the provider object before rollback. */
static struct ibv_qp *finish_reserved_qp(struct ibv_qp *qp, uint32_t tenant_id,
                                         int provider_errno) {
    if (qp && (lifecycle_fault("qp_commit") || tenant_commit_qp_allocation(tenant_id) != 0)) {
        int commit_errno = errno;
        int cleanup_rc = lifecycle_destroy_qp(qp, 1);
        if (cleanup_rc != 0) {
            /* The object still exists. Keep its reservation until confirmed
             * process/kernel reclaim; returning NULL must never free quota. */
            fprintf(stderr, "[LIFECYCLE] qp_commit_cleanup_failed pid=%ld rc=%d action=retain_charge\n",
                    (long)getpid(), cleanup_rc);
            update_current_process_resource_snapshot();
            errno = commit_errno ? commit_errno : EIO;
            return NULL;
        }
        tenant_rollback_qp_allocation(tenant_id);
        pthread_mutex_lock(&g_intercept_state.resource_mutex);
        if (g_intercept_state.qp_count > 0) g_intercept_state.qp_count--;
        if (g_qp_inflight_count > 0) g_qp_inflight_count--;
        pthread_mutex_unlock(&g_intercept_state.resource_mutex);
        update_current_process_resource_snapshot();
        errno = commit_errno ? commit_errno : EIO;
        return NULL;
    }
    if (qp) {
        pthread_mutex_lock(&g_intercept_state.resource_mutex);
        if (g_qp_inflight_count > 0) g_qp_inflight_count--;
        pthread_mutex_unlock(&g_intercept_state.resource_mutex);
        update_current_process_resource_snapshot();
        return qp;
    }

    tenant_rollback_qp_allocation(tenant_id);
    pthread_mutex_lock(&g_intercept_state.resource_mutex);
    if (g_intercept_state.qp_count > 0) g_intercept_state.qp_count--;
    if (g_qp_inflight_count > 0) g_qp_inflight_count--;
    pthread_mutex_unlock(&g_intercept_state.resource_mutex);
    update_current_process_resource_snapshot();
    errno = provider_errno;
    return NULL;
}

/* 被拦截的ibv_create_qp函数 */
struct ibv_qp *ibv_create_qp(struct ibv_pd *pd, struct ibv_qp_init_attr *qp_init_attr) {
    pthread_once(&hooks_init_once, init_function_pointers);
    
    if (!rdma_intercept_is_enabled() || !real_ibv_create_qp) {
        if (real_ibv_create_qp) {
            return real_ibv_create_qp(pd, qp_init_attr);
        }
        errno = ENOSYS;
        return NULL;
    }

    /* 第一步：检查无副作用的限制（类型、进程级、全局），不修改任何计数 */
    if (!check_qp_creation_restrictions(pd, qp_init_attr)) {
        errno = EPERM;
        return NULL;
    }

    uint32_t tenant_id = get_current_tenant_id();

    /* Reserve the tenant charge before entering the provider. */
    if (tenant_id != 0 && tenant_initialized) {
        int brc = bundle_check_and_consume(tenant_id, 0, 0);
        if (brc < 0) {
            errno = EAGAIN;
            return NULL;
        }
        if (brc == 0 && !check_tenant_qp_limit(tenant_id)) {
            DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] QP creation denied: tenant %u QP limit reached\n", tenant_id);
            errno = EPERM;
            return NULL;
        }
        qp_trace_event("QP_RESERVED", NULL, tenant_id, 1,
                       qp_trace_count(tenant_id));
    } else {
        DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] QP creation denied: process has no registered tenant identity\n");
        errno = EPERM;
        return NULL;
    }

    lifecycle_stop("qp_after_reserve");
    pthread_mutex_lock(&g_intercept_state.resource_mutex);
    g_intercept_state.qp_count++;
    g_qp_inflight_count++;
    pthread_mutex_unlock(&g_intercept_state.resource_mutex);

    if (g_intercept_state.config.enable_qp_control) {
        DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] QP attr before clip: max_send_wr=%u max_recv_wr=%u max_send_sge=%u max_recv_sge=%u\n",
               qp_init_attr->cap.max_send_wr,
               qp_init_attr->cap.max_recv_wr,
               qp_init_attr->cap.max_send_sge,
               qp_init_attr->cap.max_recv_sge);
        if (g_intercept_state.config.max_recv_wr_limit > 0 &&
            qp_init_attr->cap.max_recv_wr > g_intercept_state.config.max_recv_wr_limit) {
            qp_init_attr->cap.max_recv_wr = g_intercept_state.config.max_recv_wr_limit;
        }
        if (g_intercept_state.config.max_send_wr_limit > 0 &&
            qp_init_attr->cap.max_send_wr > g_intercept_state.config.max_send_wr_limit) {
            qp_init_attr->cap.max_send_wr = g_intercept_state.config.max_send_wr_limit;
        }
    }

    test_qp_pre_provider_delay();
    struct ibv_qp *qp = real_ibv_create_qp(pd, qp_init_attr);
    int provider_errno = errno;
#ifdef MTRDMA_FAULT_INJECTION
    if (qp) lifecycle_stop("qp_after_provider");
#endif
    qp = finish_reserved_qp(qp, tenant_id, provider_errno);
    qp_trace_event(qp ? "QP_CREATE_OK" : "QP_CREATE_ROLLBACK", qp, tenant_id,
                   qp ? 0 : -1, qp_trace_count(tenant_id));
    return qp;
}

/* 检查QP创建是否符合资源限制（扩展属性版本，用于ibv_create_qp_ex回调包装） */
static bool check_qp_creation_restrictions_extended(struct ibv_qp_init_attr_ex *qp_init_attr_ex, struct ibv_pd *pd) {
    (void)pd;

    if (qp_init_attr_ex->cap.max_send_wr > g_intercept_state.config.max_send_wr_limit ||
        qp_init_attr_ex->cap.max_recv_wr > g_intercept_state.config.max_recv_wr_limit) {
        DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] QP creation denied: WR depth exceeds configured limit (extended)\n");
        errno = EPERM;
        return false;
    }

    if (!g_intercept_state.config.enable_qp_control) {
        return true;
    }

    switch (qp_init_attr_ex->qp_type) {
        case IBV_QPT_RC:
            if (!g_intercept_state.config.allow_rc_qp) {
                DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] RC QP creation denied (create_qp_ex callback)\n");
                return false;
            }
            break;
        case IBV_QPT_UC:
            if (!g_intercept_state.config.allow_uc_qp) {
                DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] UC QP creation denied (create_qp_ex callback)\n");
                return false;
            }
            break;
        case IBV_QPT_UD:
            if (!g_intercept_state.config.allow_ud_qp) {
                DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] UD QP creation denied (create_qp_ex callback)\n");
                return false;
            }
            break;
        default:
            break;
    }

    pthread_mutex_lock(&g_intercept_state.resource_mutex);
    uint32_t effective_qp_count =
        g_intercept_state.qp_count > 0 ? (uint32_t)g_intercept_state.qp_count : 0;
    pthread_mutex_unlock(&g_intercept_state.resource_mutex);
    if ((effective_qp_count + 1) > g_intercept_state.config.max_qp_per_process) {
        DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] QP creation denied (create_qp_ex callback): per-process limit\n");
        return false;
    }

    resource_usage_t global_usage;
    int global_err = get_global_resources_via_shared_memory(&global_usage);
    if (global_err == 0) {
        if ((uint32_t)global_usage.qp_count >= g_intercept_state.config.max_global_qp) {
            DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] QP creation denied (create_qp_ex callback): global limit\n");
            return false;
        }
    }

    return true;
}

/* 在verbs context表中查找对应的原始create_qp_ex回调 */
static ibv_create_qp_ex_fn find_original_create_qp_ex(struct ibv_context *context) {
    pthread_mutex_lock(&g_verb_ctx_mutex);
    for (int i = 0; i < g_verb_ctx_count; i++) {
        if (g_verb_ctx_table[i].context == context) {
            ibv_create_qp_ex_fn original = g_verb_ctx_table[i].original_create_qp_ex;
            pthread_mutex_unlock(&g_verb_ctx_mutex);
            return original;
        }
    }
    pthread_mutex_unlock(&g_verb_ctx_mutex);
    return NULL;
}

/* 替换create_qp_ex回调的包装函数 */
static struct ibv_qp *create_qp_ex_wrapper(struct ibv_context *context,
                                            struct ibv_qp_init_attr_ex *qp_init_attr_ex) {
    ibv_create_qp_ex_fn original = find_original_create_qp_ex(context);
    if (!original) {
        DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] create_qp_ex_wrapper: original callback not found!\n");
        errno = ENOSYS;
        return NULL;
    }

    if (!rdma_intercept_is_enabled()) {
        return original(context, qp_init_attr_ex);
    }

    struct ibv_pd *pd = qp_init_attr_ex ? qp_init_attr_ex->pd : NULL;

    if (!check_qp_creation_restrictions_extended(qp_init_attr_ex, pd)) {
        errno = EPERM;
        return NULL;
    }

    uint32_t tenant_id = get_current_tenant_id();

    if (tenant_id != 0 && tenant_initialized) {
        int brc = bundle_check_and_consume(tenant_id, 0, 0);
        if (brc < 0) {
            errno = EAGAIN;
            return NULL;
        }
        if (brc == 0 && !check_tenant_qp_limit(tenant_id)) {
            DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] QP creation denied (create_qp_ex callback): tenant %u QP limit reached\n", tenant_id);
            errno = EPERM;
            return NULL;
        }
    } else {
        DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] QP creation denied (create_qp_ex callback): process has no registered tenant identity\n");
        errno = EPERM;
        return NULL;
    }

    lifecycle_stop("qp_after_reserve");
    pthread_mutex_lock(&g_intercept_state.resource_mutex);
    g_intercept_state.qp_count++;
    g_qp_inflight_count++;
    pthread_mutex_unlock(&g_intercept_state.resource_mutex);

    if (g_intercept_state.config.enable_qp_control) {
        if (g_intercept_state.config.max_recv_wr_limit > 0 &&
            qp_init_attr_ex->cap.max_recv_wr > g_intercept_state.config.max_recv_wr_limit) {
            qp_init_attr_ex->cap.max_recv_wr = g_intercept_state.config.max_recv_wr_limit;
        }
        if (g_intercept_state.config.max_send_wr_limit > 0 &&
            qp_init_attr_ex->cap.max_send_wr > g_intercept_state.config.max_send_wr_limit) {
            qp_init_attr_ex->cap.max_send_wr = g_intercept_state.config.max_send_wr_limit;
        }
    }

    test_qp_pre_provider_delay();
    struct ibv_qp *qp = original(context, qp_init_attr_ex);
    int provider_errno = errno;
#ifdef MTRDMA_FAULT_INJECTION
    if (qp) lifecycle_stop("qp_after_provider");
#endif
    return finish_reserved_qp(qp, tenant_id, provider_errno);
}

/* 被拦截的ibv_open_device函数 - 在打开设备后替换create_qp_ex回调 */
struct ibv_context *ibv_open_device(struct ibv_device *device) {
    pthread_once(&hooks_init_once, init_function_pointers);

    if (!rdma_intercept_is_enabled() || !real_ibv_open_device) {
        if (real_ibv_open_device) {
            return real_ibv_open_device(device);
        }
        errno = ENOSYS;
        return NULL;
    }

    struct ibv_context *ctx = real_ibv_open_device(device);

    if (ctx) {
        struct verbs_context *vctx = verbs_get_ctx(ctx);
        if (vctx && vctx->create_qp_ex && vctx->create_qp_ex != create_qp_ex_wrapper) {
            pthread_mutex_lock(&g_verb_ctx_mutex);
            if (g_verb_ctx_count < MAX_VERBS_CONTEXTS) {
                g_verb_ctx_table[g_verb_ctx_count].context = ctx;
                g_verb_ctx_table[g_verb_ctx_count].original_create_qp_ex = vctx->create_qp_ex;
                g_verb_ctx_count++;
                DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] Replacing create_qp_ex callback for context %p (table index %d)\n",
                       (void*)ctx, g_verb_ctx_count - 1);
            }
            vctx->create_qp_ex = create_qp_ex_wrapper;
            pthread_mutex_unlock(&g_verb_ctx_mutex);
        } else if (!vctx) {
            DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] Warning: verbs_get_ctx returned NULL (abi_compat mismatch?)\n");
            DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT]   ctx->abi_compat = %p, __VERBS_ABI_IS_EXTENDED = %p\n",
                   (void*)ctx->abi_compat, (void*)__VERBS_ABI_IS_EXTENDED);
        }
    }

    return ctx;
}

/* 被拦截的ibv_destroy_qp函数 */
int ibv_destroy_qp(struct ibv_qp *qp) {
    pthread_once(&hooks_init_once, init_function_pointers);
    
    if (!rdma_intercept_is_enabled() || !real_ibv_destroy_qp) {
        if (real_ibv_destroy_qp) {
            return real_ibv_destroy_qp(qp);
        }
        errno = ENOSYS;
        return -1;
    }

    uint32_t tenant_id = get_current_tenant_id();
    qp_trace_event("QP_DESTROY_BEGIN", qp, tenant_id, 0,
                   qp_trace_count(tenant_id));
    int destroy_reserved = 0;
    if (tenant_id != 0 && tenant_initialized) {
        destroy_reserved = (tenant_begin_destroy_qp(tenant_id) == 0);
        if (!destroy_reserved)
            fprintf(stderr, "[LIFECYCLE] qp_begin_destroy_failed pid=%ld tenant=%u\n",
                    (long)getpid(), tenant_id);
    }
    int result = lifecycle_destroy_qp(qp, 0);
    
    if (result == 0) {
#ifdef MTRDMA_FAULT_INJECTION
        lifecycle_stop("qp_after_destroy_provider");
#endif
        pthread_mutex_lock(&g_intercept_state.resource_mutex);
        if (g_intercept_state.qp_count > 0) {
            g_intercept_state.qp_count--;
        }
        pthread_mutex_unlock(&g_intercept_state.resource_mutex);
        
        /* 更新租户资源 */
        qp_trace_event("QP_DESTROY_PROVIDER_OK", qp, tenant_id, 0,
                       qp_trace_count(tenant_id));
#ifdef MTRDMA_ACCOUNTING_TRACE
        g_trace_qp_handle = qp;
        mtrdma_tenant_trace_handle = qp;
#endif
        if (destroy_reserved && tenant_finish_destroy_qp(tenant_id) != 0)
            fprintf(stderr, "[LIFECYCLE] qp_finish_destroy_failed pid=%ld tenant=%u\n",
                    (long)getpid(), tenant_id);
#ifdef MTRDMA_ACCOUNTING_TRACE
        g_trace_qp_handle = NULL;
        mtrdma_tenant_trace_handle = NULL;
#endif
        update_current_process_resource_snapshot();
        
        DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] QP destroyed: %p\n", qp);
    } else {
        if (destroy_reserved) tenant_abort_destroy_qp(tenant_id);
        qp_trace_event("QP_DESTROY_PROVIDER_FAIL", qp, tenant_id, 0,
                       qp_trace_count(tenant_id));
    }

    return result;
}

/* 被拦截的ibv_reg_mr函数 - 使用不同名称避免宏冲突 */
static struct ibv_mr *register_tenant_mr(struct ibv_pd *pd, void *addr, size_t length,
                                         uint64_t iova, unsigned int access, bool use_iova2) {
    pthread_once(&hooks_init_once, init_function_pointers);
    if (zc_pass_enabled()) { atomic_fetch_add_explicit(&g_zc_pass_reg, 1, memory_order_relaxed);
        if (use_iova2) { if (real_ibv_reg_mr_iova2) return real_ibv_reg_mr_iova2(pd, addr, length, iova, access); }
        else if (real_ibv_reg_mr) return real_ibv_reg_mr(pd, addr, length, access);
        errno = ENOSYS; return NULL; }

    if (use_iova2 ? !real_ibv_reg_mr_iova2 : !real_ibv_reg_mr) {
        errno = ENOSYS;
        return NULL;
    }
    if (!rdma_intercept_is_enabled() || forwarding_mr_registration)
        return use_iova2 ? real_ibv_reg_mr_iova2(pd, addr, length, iova, access)
                         : real_ibv_reg_mr(pd, addr, length, (int)access);

    uint32_t tenant_id = get_current_tenant_id();
    bool tenant_reserved = tenant_id != 0 && tenant_initialized;

    if (tenant_reserved) {
        pthread_once(&g_pace_once, zc_pace_init);
        if ((g_coord_reg_bp && g_pace_slot_ptr && g_pace_interval_ns) || g_fair_admit || g_behavior_admit) {
            tenant_shared_memory_t *shm = tenant_shm_get_ptr();
            uint32_t tid = g_pace_tenant_id ? g_pace_tenant_id : tenant_id;
            uint32_t cap = g_pace_mr_cap;
            if (shm && tid < MAX_TENANTS) {
                if (cap == 0) cap = __atomic_load_n(&shm->tenants[tid].quota.max_mr_per_tenant, __ATOMIC_RELAXED);
                int cur = __atomic_load_n(&shm->tenants[tid].usage.mr_count, __ATOMIC_RELAXED);
                if (cap > 0 && cur > 0 && (((uint64_t)cur * 100ull) / (uint64_t)cap) >= g_coord_soft_pct) {
                    if (g_fair_admit) {
                        uint32_t procs = __atomic_load_n(&shm->tenants[tid].process_count, __ATOMIC_RELAXED);
                        if (procs < 1) procs = 1;
                        uint32_t fair_cap = cap / procs;
                        if (fair_cap < 1) fair_cap = 1;
                        if (atomic_load_explicit(&g_fast_mr_count, memory_order_relaxed) >= fair_cap) {
                            errno = EPERM;
                            return NULL;
                        }
                    }
                    if (g_behavior_admit && zc_ewma_get_rate() >= g_ewma_thresh_ops) {
                        errno = EPERM;
                        return NULL;
                    }
                    if (g_coord_reg_bp && g_pace_slot_ptr && g_pace_interval_ns) {
                        pace_mr_op(false);
                    }
                }
            }
        }
    }
    int brc = bundle_check_and_consume(tenant_id, 1, (uint64_t)length);
    if (brc < 0) {
        errno = EAGAIN;
        return NULL;
    }
    if (brc == 0 && !check_tenant_mr_limit_inline(tenant_id, length)) {
        DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] MR registration denied: tenant %u MR limit exceeded\n", tenant_id);
        errno = EPERM;
        return NULL;
    }

    if (!check_mr_rate_limit()) {
        if (tenant_reserved) tenant_rollback_mr_allocation(tenant_id, (uint64_t)length);
        DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] MR registration denied: tenant %u rate limit exceeded\n", tenant_id);
        errno = EAGAIN;
        return NULL;
    }

    if (tenant_reserved) {
        lifecycle_stop("mr_after_reserve");
        fast_mr_add_count(1);
        fast_mr_add_bytes(length, true);
        fast_mr_add_inflight(length, true);
    }

    /* Test-only delay: keep the MR reservation observable before entering the
     * provider so fault-injection tests can SIGKILL during the in-flight state. */
#ifdef MTRDMA_FAULT_INJECTION
    const char *delay_text = getenv("MTRDMA_TEST_MR_PRE_PROVIDER_DELAY_MS");
    if (delay_text && delay_text[0]) {
        char *delay_end = NULL;
        errno = 0;
        unsigned long delay_ms = strtoul(delay_text, &delay_end, 10);
        if (errno == 0 && delay_end && *delay_end == '\0' &&
            delay_ms > 0 && delay_ms <= 10000)
            usleep((useconds_t)delay_ms * 1000U);
    }
#endif

    pace_mr_op(false);

    /* libibverbs may forward legacy registration through the iova2 symbol. */
    forwarding_mr_registration = true;
    struct ibv_mr *mr = use_iova2
        ? real_ibv_reg_mr_iova2(pd, addr, length, iova, access)
        : real_ibv_reg_mr(pd, addr, length, (int)access);
    int provider_errno = errno;
    forwarding_mr_registration = false;

#ifdef MTRDMA_FAULT_INJECTION
    /* Test-only window: provider object exists, ledger commit has not run.
     * Fork here (not in the worker) so the child inherits the live MR and
     * device descriptor; killing the creator must not release its charge. */
    if (mr && getenv("MTRDMA_TEST_FORK_MR_AFTER_PROVIDER")) {
        pid_t child = fork();
        if (child == 0) {
            for (;;) pause();
        }
        if (child > 0) {
            fprintf(stderr, "MR_INHERITOR pid=%ld child=%ld\n", (long)getpid(), (long)child);
            fflush(stderr);
        }
    }
    lifecycle_stop("mr_after_provider");
#endif

    if (mr && tenant_reserved && (lifecycle_fault("mr_commit") || tenant_commit_mr_allocation(tenant_id, (uint64_t)length) != 0)) {
        int commit_errno = errno;
        int cleanup_rc = lifecycle_dereg_mr(mr, 1);
        if (cleanup_rc != 0) {
            fprintf(stderr, "[LIFECYCLE] mr_commit_cleanup_failed pid=%ld rc=%d action=retain_charge\n",
                    (long)getpid(), cleanup_rc);
            update_current_process_resource_snapshot();
            errno = commit_errno ? commit_errno : EIO;
            return NULL;
        }
        tenant_rollback_mr_allocation(tenant_id, (uint64_t)length);
        fast_mr_add_count(-1);
        fast_mr_add_bytes(length, false);
        fast_mr_add_inflight(length, false);
        update_current_process_resource_snapshot();
        errno = commit_errno ? commit_errno : EIO;
        return NULL;
    }

    if (mr) {
        if (tenant_reserved) fast_mr_add_inflight(length, false);
        else { fast_mr_add_count(1); fast_mr_add_bytes(length, true); }
        update_current_process_resource_snapshot();
        DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] MR registered: %p, length=%zu\n", mr, length);
    } else if (tenant_reserved) {
        tenant_rollback_mr_allocation(tenant_id, (uint64_t)length);
        fast_mr_add_count(-1);
        fast_mr_add_bytes(length, false);
        fast_mr_add_inflight(length, false);
        update_current_process_resource_snapshot();
        errno = provider_errno;
    }

    if (mr) if (zc_stats_enabled()) atomic_fetch_add_explicit(&g_zc_reg_ok, 1, memory_order_relaxed);
    else if (zc_stats_enabled()) atomic_fetch_add_explicit(&g_zc_reg_fail, 1, memory_order_relaxed);
    return mr;
}

struct ibv_mr *__real_ibv_reg_mr_tenant(struct ibv_pd *pd, void *addr, size_t length, int access) {
    return register_tenant_mr(pd, addr, length, (uintptr_t)addr, (unsigned int)access, false);
}

struct ibv_mr *ibv_reg_mr_iova2(struct ibv_pd *pd, void *addr, size_t length,
                               uint64_t iova, unsigned int access) {
    if (zc_lat_enabled()) {
        uint64_t zc_t0 = zc_now_ns();
        struct ibv_mr *zr = register_tenant_mr(pd, addr, length, iova, access, true);
        zc_lat_record(zc_lat_reg, zc_now_ns() - zc_t0);
        return zr;
    }
    return register_tenant_mr(pd, addr, length, iova, access, true);
}

/* 被拦截的ibv_dereg_mr函数 - 使用不同名称避免宏冲突 */
int __real_ibv_dereg_mr_tenant(struct ibv_mr *mr) {
    pthread_once(&hooks_init_once, init_function_pointers);
    if (zc_pass_enabled()) { atomic_fetch_add_explicit(&g_zc_pass_dereg, 1, memory_order_relaxed);
        if (real_ibv_dereg_mr) return real_ibv_dereg_mr(mr);
        errno = ENOSYS; return -1; }
    
    if (!rdma_intercept_is_enabled() || !real_ibv_dereg_mr) {
        if (real_ibv_dereg_mr) {
            return real_ibv_dereg_mr(mr);
        }
        errno = ENOSYS;
        return -1;
    }
    
    /* 检查MR操作速率限制 */
    if (!check_mr_rate_limit()) {
        DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] MR deregistration denied: rate limit exceeded\n");
        errno = EAGAIN;  /* 使用EAGAIN表示速率限制 */
        return -1;
    }

    zc_ewma_on_dereg();
    pace_mr_op(true);
    size_t mr_length = mr ? mr->length : 0;
    uint32_t tenant_id = get_current_tenant_id();
    int destroy_reserved = 0;
    if (tenant_id != 0 && tenant_initialized) {
        destroy_reserved = (tenant_begin_destroy_mr(tenant_id, (uint64_t)mr_length) == 0);
        if (!destroy_reserved)
            fprintf(stderr, "[LIFECYCLE] mr_begin_destroy_failed pid=%ld tenant=%u len=%zu\n",
                    (long)getpid(), tenant_id, mr_length);
    }
    int result = lifecycle_dereg_mr(mr, 0);
    if (result == 0) if (zc_stats_enabled()) atomic_fetch_add_explicit(&g_zc_dereg_ok, 1, memory_order_relaxed);
    else if (zc_stats_enabled()) atomic_fetch_add_explicit(&g_zc_dereg_fail, 1, memory_order_relaxed);
    
    if (result == 0) {
#ifdef MTRDMA_FAULT_INJECTION
        lifecycle_stop("mr_after_dereg_provider");
#endif
        fast_mr_add_count(-1);
        fast_mr_add_bytes(mr_length, false);
        
        /* 更新租户资源 */
        if (destroy_reserved &&
            tenant_finish_destroy_mr(tenant_id, (uint64_t)mr_length) != 0)
            fprintf(stderr, "[LIFECYCLE] mr_finish_destroy_failed pid=%ld tenant=%u len=%zu\n",
                    (long)getpid(), tenant_id, mr_length);
        update_current_process_resource_snapshot();
        
        DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] MR deregistered: %p\n", mr);
    } else if (destroy_reserved) {
        tenant_abort_destroy_mr(tenant_id, (uint64_t)mr_length);
    }

    return result;
}

/* 被拦截的ibv_create_cq函数 */
struct ibv_cq *ibv_create_cq(struct ibv_context *context, int cqe, void *cq_context,
                            struct ibv_comp_channel *channel, int comp_vector) {
    pthread_once(&hooks_init_once, init_function_pointers);
    
    if (!rdma_intercept_is_enabled() || !real_ibv_create_cq) {
        if (real_ibv_create_cq) {
            return real_ibv_create_cq(context, cqe, cq_context, channel, comp_vector);
        }
        errno = ENOSYS;
        return NULL;
    }

    uint32_t tid = get_current_tenant_id();
    int brc = bundle_check_and_consume(tid, 3, 0);
    if (brc < 0) {
        errno = EAGAIN;
        return NULL;
    }
    int pre_cq = (brc == 1);
    if (brc == 0 && tid != 0 && tenant_initialized) {
        if (!tenant_try_allocate_cq(tid)) {
            errno = EAGAIN;
            return NULL;
        }
        pre_cq = 1;
    }

    struct ibv_cq *cq = real_ibv_create_cq(context, cqe, cq_context, channel, comp_vector);
    
    if (cq) {
        if (pre_cq) {
            tenant_commit_cq_allocation(tid);
        } else {
            update_tenant_resource_count(tid, 3, 1); // 3=CQ
        }
        DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] CQ created: %p\n", cq);
    } else if (pre_cq) {
        tenant_rollback_cq_allocation(tid);
    }

    return cq;
}

/* 被拦截的ibv_destroy_cq函数 */
int ibv_destroy_cq(struct ibv_cq *cq) {
    pthread_once(&hooks_init_once, init_function_pointers);
    
    if (!rdma_intercept_is_enabled() || !real_ibv_destroy_cq) {
        if (real_ibv_destroy_cq) {
            return real_ibv_destroy_cq(cq);
        }
        errno = ENOSYS;
        return -1;
    }

    uint32_t tenant_id = get_current_tenant_id();
    int destroy_reserved = 0;
    if (tenant_id != 0 && tenant_initialized)
        destroy_reserved = (tenant_begin_destroy_cq(tenant_id) == 0);
    int result = real_ibv_destroy_cq(cq);
    
    if (result == 0) {
        /* 更新租户资源 */
        if (destroy_reserved && tenant_finish_destroy_cq(tenant_id) != 0)
            fprintf(stderr, "[LIFECYCLE] cq_finish_destroy_failed pid=%ld tenant=%u\n",
                    (long)getpid(), tenant_id);
        DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] CQ destroyed: %p\n", cq);
    } else if (destroy_reserved) {
        tenant_abort_destroy_cq(tenant_id);
    }

    return result;
}

/* 被拦截的ibv_alloc_pd函数 */
struct ibv_pd *ibv_alloc_pd(struct ibv_context *context) {
    pthread_once(&hooks_init_once, init_function_pointers);
    
    if (!rdma_intercept_is_enabled() || !real_ibv_alloc_pd) {
        if (real_ibv_alloc_pd) {
            return real_ibv_alloc_pd(context);
        }
        errno = ENOSYS;
        return NULL;
    }

    uint32_t tid = get_current_tenant_id();
    int brc = bundle_check_and_consume(tid, 4, 0);
    if (brc < 0) {
        errno = EAGAIN;
        return NULL;
    }
    int pre_pd = (brc == 1);
    if (brc == 0 && tid != 0 && tenant_initialized) {
        if (!tenant_try_allocate_pd(tid)) {
            errno = EAGAIN;
            return NULL;
        }
        pre_pd = 1;
    }

    struct ibv_pd *pd = real_ibv_alloc_pd(context);
    
    if (pd) {
        if (pre_pd) {
            tenant_commit_pd_allocation(tid);
        } else {
            update_tenant_resource_count(tid, 4, 1); // 4=PD
        }
        DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] PD allocated: %p\n", pd);
    } else if (pre_pd) {
        tenant_rollback_pd_allocation(tid);
    }

    return pd;
}

/* 被拦截的ibv_dealloc_pd函数 */
int ibv_dealloc_pd(struct ibv_pd *pd) {
    pthread_once(&hooks_init_once, init_function_pointers);
    
    if (!rdma_intercept_is_enabled() || !real_ibv_dealloc_pd) {
        if (real_ibv_dealloc_pd) {
            return real_ibv_dealloc_pd(pd);
        }
        errno = ENOSYS;
        return -1;
    }

    uint32_t tenant_id = get_current_tenant_id();
    int destroy_reserved = 0;
    if (tenant_id != 0 && tenant_initialized)
        destroy_reserved = (tenant_begin_destroy_pd(tenant_id) == 0);
    int result = real_ibv_dealloc_pd(pd);
    
    if (result == 0) {
        /* 更新租户资源 */
        if (destroy_reserved && tenant_finish_destroy_pd(tenant_id) != 0)
            fprintf(stderr, "[LIFECYCLE] pd_finish_destroy_failed pid=%ld tenant=%u\n",
                    (long)getpid(), tenant_id);
        DEBUG_FPRINTF(stderr, "[RDMA_HOOKS_TENANT] PD deallocated: %p\n", pd);
    } else if (destroy_reserved) {
        tenant_abort_destroy_pd(tenant_id);
    }

    return result;
}

/* LD_PRELOAD使用的实际拦截函数 - 包装租户检查函数
 * 注意：需要在包含verbs.h之前#undef ibv_reg_mr，因为它是一个宏
 */
#ifdef ibv_reg_mr
#undef ibv_reg_mr
#endif
struct ibv_mr *ibv_reg_mr(struct ibv_pd *pd, void *addr, size_t length, int access) {
    return __real_ibv_reg_mr_tenant(pd, addr, length, access);
}

#ifdef ibv_dereg_mr
#undef ibv_dereg_mr
#endif
int ibv_dereg_mr(struct ibv_mr *mr) {
    if (zc_lat_enabled()) {
        uint64_t zc_t0 = zc_now_ns();
        int zr = __real_ibv_dereg_mr_tenant(mr);
        zc_lat_record(zc_lat_dereg, zc_now_ns() - zc_t0);
        return zr;
    }
    return __real_ibv_dereg_mr_tenant(mr);
}
