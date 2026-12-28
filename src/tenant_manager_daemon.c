#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <mntent.h>
#include <signal.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "mtrdma_binding.h"
#include "shm/shared_memory.h"
#include "shm/shared_memory_tenant.h"
#include "rdma_reconcile.h"

#define CONTROL_SOCKET_DEFAULT "/tmp/rdma_tenant_manager.sock"
#define BUFFER_SIZE 4096

static volatile sig_atomic_t running = 1;
static pthread_t g_worker_thread;
static int control_fd = -1;

typedef struct {
    int valid;
    tenant_quota_t quota;
} quota_baseline_t;

static quota_baseline_t quota_baselines[MAX_TENANTS];
/* Guards quota_baselines: the maintenance worker (reconcile/heartbeat) and
 * the main-loop QUOTA command are different threads since plan b. */
static pthread_mutex_t g_quota_mutex = PTHREAD_MUTEX_INITIALIZER;
#define GC_PENDING_CAP ((int)MTRDMA_MAX_BINDINGS)
typedef struct {
    int active;
    int have_usage;
    int timeout_warned;
    mtrdma_binding_entry_t binding;
    resource_usage_t usage;
    time_t first_seen;
} pending_reclaim_t;
static pending_reclaim_t pending_reclaims[GC_PENDING_CAP];
static unsigned int pending_reclaim_timeout_sec = 300;
static int quota_equal(const tenant_quota_t *a, const tenant_quota_t *b);

static void reassert_policy_table(void) {
    pthread_mutex_lock(&g_quota_mutex);
    for (uint32_t id = 1; id < MAX_TENANTS; id++) {
        if (quota_baselines[id].valid) {
            tenant_quota_t observed;
            if (tenant_policy_get_quota(id, &observed) == 0 &&
                !quota_equal(&observed, &quota_baselines[id].quota)) {
                fprintf(stderr,
                        "[POLICY] heartbeat_tamper_detected tenant=%u expected_qp=%u observed_qp=%u"
                        " expected_mr=%u observed_mr=%u action=reassert\n",
                        id, quota_baselines[id].quota.max_qp_per_tenant,
                        observed.max_qp_per_tenant,
                        quota_baselines[id].quota.max_mr_per_tenant,
                        observed.max_mr_per_tenant);
            }
            if (tenant_policy_reassert(id, &quota_baselines[id].quota) != 0)
                fprintf(stderr, "[POLICY] heartbeat_reassert_failed tenant=%u\n", id);
        }
    }
    pthread_mutex_unlock(&g_quota_mutex);
}

static int quota_equal(const tenant_quota_t *a, const tenant_quota_t *b) {
    return a->max_qp_per_tenant == b->max_qp_per_tenant &&
           a->max_mr_per_tenant == b->max_mr_per_tenant &&
           a->max_memory_per_tenant == b->max_memory_per_tenant &&
           a->max_cq_per_tenant == b->max_cq_per_tenant &&
           a->max_pd_per_tenant == b->max_pd_per_tenant;
}

static void rebuild_global_snapshot(void) {
    if (tenant_rebuild_global_usage_snapshot() == 0) {
        resource_usage_t global;
        if (shm_get_global_resources(&global) == 0)
            fprintf(stderr,
                    "[RECONCILE] global_snapshot_rebuilt qp=%d mr=%d bytes=%" PRIu64 "\n",
                    global.qp_count, global.mr_count, global.memory_used);
    } else {
        fprintf(stderr, "[RECONCILE] global_snapshot_rebuild_failed\n");
    }
}

static int pending_find(pid_t pid, uint64_t start_time) {
    for (int i = 0; i < GC_PENDING_CAP; i++)
        if (pending_reclaims[i].active &&
            pending_reclaims[i].binding.pid == (int32_t)pid &&
            pending_reclaims[i].binding.start_time == start_time) return i;
    return -1;
}

static void pending_add(const mtrdma_binding_entry_t *entry) {
    if (!entry || entry->pid <= 0) return;
    if (pending_find((pid_t)entry->pid, entry->start_time) >= 0) return;
    for (int i = 0; i < GC_PENDING_CAP; i++) {
        if (pending_reclaims[i].active) continue;
        pending_reclaim_t *p = &pending_reclaims[i];
        memset(p, 0, sizeof(*p));
        p->active = 1;
        p->binding = *entry;
        p->first_seen = time(NULL);
        p->have_usage = shm_get_process_resources_identity(
            (pid_t)entry->pid, entry->start_time, &p->usage) == 0;
        fprintf(stderr,
                "[GC] pending_reclaim pid=%d start=%llu tenant=%u qp_charge=%d mr_charge=%d bytes=%llu usage_row=%s timeout_sec=%u action=retain_charge\n",
                entry->pid, (unsigned long long)entry->start_time,
                entry->tenant_id, p->usage.qp_count, p->usage.mr_count,
                (unsigned long long)p->usage.memory_used,
                p->have_usage ? "present" : "missing", pending_reclaim_timeout_sec);
        return;
    }
    fprintf(stderr,
            "[GC] ERROR pending_reclaim_table_full pid=%d start=%llu action=retain_binding_and_charge\n",
            entry->pid, (unsigned long long)entry->start_time);
}

static void pending_warn_timeouts(void) {
    time_t now = time(NULL);
    for (int i = 0; i < GC_PENDING_CAP; i++) {
        pending_reclaim_t *p = &pending_reclaims[i];
        if (!p->active || p->timeout_warned || now < p->first_seen ||
            (unsigned long long)(now - p->first_seen) < pending_reclaim_timeout_sec)
            continue;
        p->timeout_warned = 1;
        fprintf(stderr,
                "[GC] WARN pending_reclaim_timeout pid=%d start=%llu tenant=%u age_sec=%llu qp_charge=%d mr_charge=%d bytes=%llu action=unreclaimable_retain_charge_no_forced_clear\n",
                p->binding.pid, (unsigned long long)p->binding.start_time,
                p->binding.tenant_id, (unsigned long long)(now - p->first_seen),
                p->usage.qp_count, p->usage.mr_count,
                (unsigned long long)p->usage.memory_used);
    }
}

static void pending_remove(int index) {
    if (index >= 0 && index < GC_PENDING_CAP)
        memset(&pending_reclaims[index], 0, sizeof(pending_reclaims[index]));
}

/* RDMA restrack deliberately omits RES_PID after the creator becomes a zombie.
 * Therefore an empty per-PID netlink result is not proof that inherited fds
 * released their objects. The cgroup RDMA controller remains the conservative
 * liveness fence: reclaim only after every HCA object in the bound tenant
 * cgroup has disappeared. A missing/unreadable counter is fail-closed. */
static int pending_cgroup_object_count(const mtrdma_binding_entry_t *binding,
                                       unsigned long long *objects) {
    char path[PATH_MAX];
    char line[512];
    FILE *fp;
    FILE *mounts;
    struct mntent *mnt;
    int have_rdma_v1 = 0, have_root_v2 = 0;
    unsigned long long total = 0;
    int saw_device = 0;

    if (!binding || !objects || !binding->cgroup_path[0]) {
        errno = EINVAL;
        return -1;
    }
    /* Match read_cgroup_path: prefer the v1 RDMA hierarchy when mounted. */
    mounts = setmntent("/proc/mounts", "r");
    if (!mounts) return -1;
    while ((mnt = getmntent(mounts)) != NULL) {
        if (!strcmp(mnt->mnt_type, "cgroup") && hasmntopt(mnt, "rdma") &&
            !strcmp(mnt->mnt_dir, "/sys/fs/cgroup/rdma")) have_rdma_v1 = 1;
        if (!strcmp(mnt->mnt_type, "cgroup2") &&
            !strcmp(mnt->mnt_dir, "/sys/fs/cgroup")) have_root_v2 = 1;
    }
    endmntent(mounts);
    if (!have_rdma_v1 && !have_root_v2) { errno = ENOTSUP; return -1; }
    if (binding->cgroup_path[0] != '/') { errno = EINVAL; return -1; }
    int n = snprintf(path, sizeof(path), "%s%s/rdma.current",
                     have_rdma_v1 ? "/sys/fs/cgroup/rdma" : "/sys/fs/cgroup",
                     binding->cgroup_path);
    if (n < 0 || (size_t)n >= sizeof(path)) { errno = ENAMETOOLONG; return -1; }
    fp = fopen(path, "r");
    if (!fp) return -1;
    while (fgets(line, sizeof(line), fp)) {
        char *save = NULL;
        char *token = strtok_r(line, " \t\r\n", &save);
        int saw_object = 0;
        if (!token) continue;
        saw_device = 1;
        while ((token = strtok_r(NULL, " \t\r\n", &save)) != NULL) {
            if (strncmp(token, "hca_object=", 11) == 0) {
                char *end = NULL;
                unsigned long long value = strtoull(token + 11, &end, 10);
                if (!end || *end != '\0') {
                    fclose(fp);
                    errno = EPROTO;
                    return -1;
                }
                total += value;
                saw_object = 1;
            }
        }
        if (!saw_object) {
            fclose(fp);
            errno = EPROTO;
            return -1;
        }
    }
    if (ferror(fp) || !saw_device) {
        fclose(fp);
        errno = EIO;
        return -1;
    }
    fclose(fp);
    *objects = total;
    return 0;
}

static void reconcile_kernel_ledger(void) {
    mtrdma_rdma_pid_usage_t rows[MTRDMA_RDMA_MAX_PID_ROWS];
    uint64_t kernel_qp[MAX_TENANTS] = {0};
    uint64_t kernel_mr[MAX_TENANTS] = {0};
    uint64_t kernel_cq[MAX_TENANTS] = {0};
    uint64_t kernel_pd[MAX_TENANTS] = {0};
    uint64_t kernel_bytes[MAX_TENANTS] = {0};
    unsigned char ambiguous_tenant[MAX_TENANTS] = {0};
    unsigned char pending_tenant[MAX_TENANTS] = {0};
    size_t row_count = 0;
    tenant_info_t active[MAX_TENANTS];
    int active_count = tenant_get_active_list(active, MAX_TENANTS);
    if (active_count < 0) {
        fprintf(stderr, "[RECONCILE] tenant_snapshot_failed; retaining ledger rows and pending charges\n");
        rebuild_global_snapshot();
        return;
    }
    /* The ledger sequence is captured before netlink. Any QP, MR, CQ or PD change after this
     * point must defer write-back instead of installing a stale kernel view. */
    if (mtrdma_rdma_collect(rows, MTRDMA_RDMA_MAX_PID_ROWS, &row_count) != 0) {
        fprintf(stderr, "[RECONCILE] kernel_snapshot_failed errno=%d (%s); retaining tenant rows and pending charges\n",
                errno, strerror(errno));
        rebuild_global_snapshot();
        return;
    }

    for (size_t i = 0; i < row_count; i++) {
        pid_t owner_pid = 0;
        uint32_t tenant_id = 0;
        int lookup = mtrdma_binding_lookup_task(rows[i].pid, &owner_pid, &tenant_id);
        if (lookup == -2) {
            if (tenant_id > 0 && tenant_id < MAX_TENANTS)
                ambiguous_tenant[tenant_id] = 1;
            for (int p = 0; p < GC_PENDING_CAP; p++) {
                pending_reclaim_t *pending = &pending_reclaims[p];
                if (pending->active &&
                    (pending->binding.pid == rows[i].pid ||
                     pending->binding.pid == owner_pid))
                    ambiguous_tenant[pending->binding.tenant_id] = 1;
            }
            fprintf(stderr,
                    "[RECONCILE] pending_pid_reused task_pid=%ld owner_pid=%ld current_tenant=%u qp=%llu mr=%llu action=retain_all_affected_ledgers\n",
                    (long)rows[i].pid, (long)owner_pid, tenant_id,
                    (unsigned long long)rows[i].qp_count,
                    (unsigned long long)rows[i].mr_count);
            continue;
        }
        if (lookup != 0) {
            fprintf(stderr,
                    "[RECONCILE] unbound_resource task_pid=%ld qp=%llu mr=%llu bytes=%llu\n",
                    (long)rows[i].pid, (unsigned long long)rows[i].qp_count,
                    (unsigned long long)rows[i].mr_count,
                    (unsigned long long)rows[i].mr_bytes);
            continue;
        }
        if (tenant_id == 0 || tenant_id >= MAX_TENANTS) {
            fprintf(stderr,
                    "[RECONCILE] invalid_binding task_pid=%ld owner_pid=%ld tenant=%u\n",
                    (long)rows[i].pid, (long)owner_pid, tenant_id);
            continue;
        }
        kernel_qp[tenant_id] += rows[i].qp_count;
        kernel_mr[tenant_id] += rows[i].mr_count;
        kernel_cq[tenant_id] += rows[i].cq_count;
        kernel_pd[tenant_id] += rows[i].pd_count;
        kernel_bytes[tenant_id] += rows[i].mr_bytes;
    }

    /* A complete QP+MR dump is the only evidence allowed to release a pending
     * process charge. If PID reuse made attribution ambiguous, retain both
     * identities until no resources with that numeric PID remain. */
    for (int p = 0; p < GC_PENDING_CAP; p++) {
        pending_reclaim_t *pending = &pending_reclaims[p];
        if (!pending->active) continue;
        uint64_t pid_qp = 0, pid_mr = 0, pid_bytes = 0;
        for (size_t r = 0; r < row_count; r++) {
            if (rows[r].pid != pending->binding.pid) continue;
            pid_qp += rows[r].qp_count;
            pid_mr += rows[r].mr_count;
            pid_bytes += rows[r].mr_bytes;
        }
        int tenant_id = (int)pending->binding.tenant_id;
        int ambiguous = tenant_id > 0 && tenant_id < MAX_TENANTS &&
                        ambiguous_tenant[tenant_id];
        if (pending->timeout_warned) {
            if (tenant_id > 0 && tenant_id < MAX_TENANTS)
                pending_tenant[tenant_id] = 1;
            fprintf(stderr,
                    "[GC] pending_unreclaimable pid=%d start=%llu tenant=%u age_sec=%llu action=retain_charge_no_automatic_reclaim\n",
                    pending->binding.pid,
                    (unsigned long long)pending->binding.start_time,
                    pending->binding.tenant_id,
                    (unsigned long long)(time(NULL) - pending->first_seen));
            continue;
        }
        unsigned long long cgroup_objects = 0;
        int cgroup_rc = pending_cgroup_object_count(&pending->binding,
                                                    &cgroup_objects);
        if (pid_qp || pid_mr || ambiguous || cgroup_rc != 0 || cgroup_objects > 0) {
            if (tenant_id > 0 && tenant_id < MAX_TENANTS)
                pending_tenant[tenant_id] = 1;
            fprintf(stderr,
                    "[GC] pending_reclaim_wait pid=%d start=%llu tenant=%u kernel_qp=%llu kernel_mr=%llu bytes=%llu pid_reuse_ambiguous=%d cgroup_objects=%llu cgroup_check=%s action=retain_charge\n",
                    pending->binding.pid,
                    (unsigned long long)pending->binding.start_time,
                    pending->binding.tenant_id,
                    (unsigned long long)pid_qp,
                    (unsigned long long)pid_mr,
                    (unsigned long long)pid_bytes, ambiguous,
                    cgroup_rc == 0 ? cgroup_objects : 0,
                    cgroup_rc == 0 ? "ok" : "unavailable_fail_closed");
            continue;
        }
        int finalize = mtrdma_binding_finalize_reclaim(
            (pid_t)pending->binding.pid, pending->binding.start_time);
        if (finalize != 0) {
            /* Identity uncertainty is also a barrier to the ordinary tenant
             * write-back below, even if no new PID-owned object exists yet. */
            if (tenant_id > 0 && tenant_id < MAX_TENANTS)
                pending_tenant[tenant_id] = 1;
            fprintf(stderr,
                    "[GC] pending_reclaim_finalize_deferred pid=%d start=%llu tenant=%u reason=pid_alive_or_reused errno=%d action=retain_charge\n",
                    pending->binding.pid,
                    (unsigned long long)pending->binding.start_time,
                    pending->binding.tenant_id, errno);
            continue;
        }
        /* Settle the dead process's committed and in-flight charges before clearing its tracking row. */
        resource_usage_t committed_now = {0};
        int read_rc = shm_get_process_resources_identity(
            (pid_t)pending->binding.pid, pending->binding.start_time,
            &committed_now);
        resource_usage_t release = read_rc == 0 ? committed_now
                                                : pending->usage;
        tenant_merge_process_inflight((pid_t)pending->binding.pid,
                                       pending->binding.start_time, &release);
        resource_usage_t cleared = {0};
        int clear_result = shm_clear_process_resources_identity(
            (pid_t)pending->binding.pid, pending->binding.start_time, &cleared);
        if (read_rc != 0 && clear_result == 0) {
            /* Row read failed but the clear captured a late commit; settle
             * once more from the cleared snapshot. */
            release = cleared;
            tenant_merge_process_inflight((pid_t)pending->binding.pid,
                                           pending->binding.start_time,
                                           &release);
        }
        tenant_resource_usage_t dead_usage = {0};
        dead_usage.qp_count = release.qp_count;
        dead_usage.qp_inflight_count = release.qp_inflight_count;
        dead_usage.mr_count = release.mr_count;
        dead_usage.memory_used = release.memory_used;
        dead_usage.mr_inflight_count = release.mr_inflight_count;
        dead_usage.mr_inflight_bytes = release.mr_inflight_bytes;
        if (pending->binding.tenant_id > 0 &&
            pending->binding.tenant_id < MAX_TENANTS)
            tenant_reclaim_process_usage(pending->binding.tenant_id, &dead_usage);
        if (pending->binding.tenant_id > 0 &&
            pending->binding.tenant_id < MAX_TENANTS)
            tenant_reclaim_process_pending(pending->binding.tenant_id,
                                           (pid_t)pending->binding.pid,
                                           pending->binding.start_time);
        tenant_unbind_process_identity((pid_t)pending->binding.pid,
                                       pending->binding.start_time);
        fprintf(stderr,
                "[GC] reclaimed_after_kernel_zero pid=%d start=%llu tenant=%u kernel_qp=0 kernel_mr=0 released_qp=%d released_mr=%d bytes=%llu age_sec=%llu process_row=%s\n",
                pending->binding.pid,
                (unsigned long long)pending->binding.start_time,
                pending->binding.tenant_id, release.qp_count, release.mr_count,
                (unsigned long long)release.memory_used,
                (unsigned long long)(time(NULL) - pending->first_seen),
                clear_result == 0 ? "cleared" : "missing_used_cached" );
        pending_remove(p);
    }

    unsigned char seen[MAX_TENANTS] = {0};
    for (int i = 0; i < active_count; i++) {
        tenant_info_t *tenant = &active[i];
        uint32_t id = tenant->tenant_id;
        if (id == 0 || id >= MAX_TENANTS) continue;
        seen[id] = 1;

        pthread_mutex_lock(&g_quota_mutex);
        quota_baseline_t *baseline = &quota_baselines[id];
        if (!baseline->valid) {
            baseline->valid = 1;
            baseline->quota = tenant->quota;
            fprintf(stderr,
                    "[RECONCILE] quota_baseline tenant=%u qp=%u mr=%u memory=%" PRIu64
                    " cq=%u pd=%u\n", id, tenant->quota.max_qp_per_tenant,
                    tenant->quota.max_mr_per_tenant,
                    tenant->quota.max_memory_per_tenant,
                    tenant->quota.max_cq_per_tenant,
                    tenant->quota.max_pd_per_tenant);
        } else if (!quota_equal(&baseline->quota, &tenant->quota)) {
            fprintf(stderr,
                    "[RECONCILE] quota_tamper tenant=%u expected_qp=%u observed_qp=%u"
                    " expected_mr=%u observed_mr=%u expected_memory=%" PRIu64
                    " observed_memory=%" PRIu64 " action=restore\n",
                    id, baseline->quota.max_qp_per_tenant,
                    tenant->quota.max_qp_per_tenant,
                    baseline->quota.max_mr_per_tenant,
                    tenant->quota.max_mr_per_tenant,
                    baseline->quota.max_memory_per_tenant,
                    tenant->quota.max_memory_per_tenant);
            if (tenant_update_quota(id, &baseline->quota) == 0)
                fprintf(stderr, "[RECONCILE] quota_restored tenant=%u\n", id);
        }
        pthread_mutex_unlock(&g_quota_mutex);

        if (pending_tenant[id]) {
            fprintf(stderr,
                    "[RECONCILE] tenant_snapshot_deferred tenant=%u reason=pending_kernel_objects action=retain_ledger\n",
                    id);
            continue;
        }
        if (ambiguous_tenant[id]) {
            fprintf(stderr,
                    "[RECONCILE] tenant_snapshot_deferred tenant=%u reason=pending_pid_reuse action=retain_ledger\n",
                    id);
            continue;
        }
        int kqp = kernel_qp[id] > INT_MAX ? INT_MAX : (int)kernel_qp[id];
        int kmr = kernel_mr[id] > INT_MAX ? INT_MAX : (int)kernel_mr[id];
        int kcq = kernel_cq[id] > INT_MAX ? INT_MAX : (int)kernel_cq[id];
        int kpd = kernel_pd[id] > INT_MAX ? INT_MAX : (int)kernel_pd[id];
        uint64_t kbytes = kernel_bytes[id];
        uint64_t expected_qp64 = (uint64_t)kqp + tenant->usage.qp_inflight_count +
                                 tenant->usage.qp_pending_destroy_count;
        uint64_t expected_mr64 = (uint64_t)kmr + tenant->usage.mr_inflight_count +
                                 tenant->usage.mr_pending_destroy_count;
        uint64_t expected_cq64 = (uint64_t)kcq +
                                 (tenant->process_count == 0 ? 0 : tenant->usage.cq_inflight_count) +
                                 tenant->usage.cq_pending_destroy_count;
        uint64_t expected_pd64 = (uint64_t)kpd +
                                 (tenant->process_count == 0 ? 0 : tenant->usage.pd_inflight_count) +
                                 tenant->usage.pd_pending_destroy_count;
        int expected_qp = expected_qp64 > INT_MAX ? INT_MAX : (int)expected_qp64;
        int expected_mr = expected_mr64 > INT_MAX ? INT_MAX : (int)expected_mr64;
        int expected_cq = expected_cq64 > INT_MAX ? INT_MAX : (int)expected_cq64;
        int expected_pd = expected_pd64 > INT_MAX ? INT_MAX : (int)expected_pd64;
        uint64_t local_bytes = tenant->usage.mr_inflight_bytes;
        if (UINT64_MAX - local_bytes >= tenant->usage.mr_pending_destroy_bytes)
            local_bytes += tenant->usage.mr_pending_destroy_bytes;
        else
            local_bytes = UINT64_MAX;
        uint64_t expected_bytes = UINT64_MAX - kbytes < local_bytes
            ? UINT64_MAX : kbytes + local_bytes;
        if (tenant->usage.qp_count != expected_qp)
            fprintf(stderr,
                    "[RECONCILE] divergence tenant=%u resource=qp kernel=%d qp_inflight=%u qp_pending_destroy=%u ledger=%d direction=%s\n",
                    id, kqp, tenant->usage.qp_inflight_count,
                    tenant->usage.qp_pending_destroy_count, tenant->usage.qp_count,
                    tenant->usage.qp_count < expected_qp ? "ledger_under" : "ledger_over");
        if (tenant->usage.mr_count != expected_mr)
            fprintf(stderr,
                    "[RECONCILE] divergence tenant=%u resource=mr kernel=%d mr_inflight=%u mr_pending_destroy=%u ledger=%d direction=%s\n",
                    id, kmr, tenant->usage.mr_inflight_count,
                    tenant->usage.mr_pending_destroy_count, tenant->usage.mr_count,
                    tenant->usage.mr_count < expected_mr ? "ledger_under" : "ledger_over");
        if (tenant->usage.cq_count != expected_cq)
            fprintf(stderr,
                    "[RECONCILE] divergence tenant=%u resource=cq kernel=%d cq_inflight=%u ledger=%d direction=%s\n",
                    id, kcq, tenant->usage.cq_inflight_count, tenant->usage.cq_count,
                    tenant->usage.cq_count < expected_cq ? "ledger_under" : "ledger_over");
        if (tenant->usage.pd_count != expected_pd)
            fprintf(stderr,
                    "[RECONCILE] divergence tenant=%u resource=pd kernel=%d pd_inflight=%u ledger=%d direction=%s\n",
                    id, kpd, tenant->usage.pd_inflight_count, tenant->usage.pd_count,
                    tenant->usage.pd_count < expected_pd ? "ledger_under" : "ledger_over");
        if (tenant->usage.memory_used != expected_bytes)
            fprintf(stderr,
                    "[RECONCILE] divergence tenant=%u resource=mr_bytes kernel=%" PRIu64
                    " ledger=%" PRIu64 " direction=%s\n",
                    id, kbytes, tenant->usage.memory_used,
                    tenant->usage.memory_used < expected_bytes ? "ledger_under" : "ledger_over");
        if (tenant->usage.qp_count != expected_qp || tenant->usage.mr_count != expected_mr ||
            tenant->usage.cq_count != expected_cq || tenant->usage.pd_count != expected_pd ||
            tenant->usage.memory_used != expected_bytes) {
            /* Reconcile kernel-observed usage via the self-locking trylock helper; skip this pass if busy. */
            int wrc = tenant_reconcile_resource_usage_trylock(
                (uint32_t)id, expected_qp, expected_mr, expected_cq,
                expected_pd, expected_bytes,
                (uint64_t)tenant->accounting_sequence);
            if (wrc == -3)
                fprintf(stderr,
                        "[RECONCILE] tenant_busy_skip tenant=%u action=retry_next_tick\n", id);
        }
    }
    for (uint32_t id = 1; id < MAX_TENANTS; id++) {
        pthread_mutex_lock(&g_quota_mutex);
        if (quota_baselines[id].valid && !seen[id]) quota_baselines[id].valid = 0;
        pthread_mutex_unlock(&g_quota_mutex);
    }
    rebuild_global_snapshot();
}

static uint64_t last_synced_cgroup_cap[MAX_TENANTS];
static unsigned char last_synced_cgroup_valid[MAX_TENANTS];

static void sync_kernel_cgroup_limits(void) {
    const char *sync_env = getenv("MTRDMA_DYNAMIC_CGROUP_SYNC");
    if (!sync_env || strcmp(sync_env, "1") != 0) return;

    tenant_info_t active[MAX_TENANTS];
    int active_count = tenant_get_active_list(active, MAX_TENANTS);
    if (active_count <= 0) return;

    char buf[16384];
    if (mtrdma_binding_list_prefixes(buf, sizeof(buf)) <= 0) return;

    const char *dev = getenv("MTRDMA_RDMA_DEVICE");
    if (!dev || !dev[0]) dev = "mlx5_2";

    char *save = NULL;
    for (char *line = strtok_r(buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        char prefix[MTRDMA_CGROUP_PATH_MAX];
        unsigned int tid = 0;
        if (sscanf(line, "%255s %u", prefix, &tid) != 2) continue;
        if (tid == 0 || tid >= MAX_TENANTS || prefix[0] != '/') continue;

        const tenant_info_t *found = NULL;
        for (int i = 0; i < active_count; i++) {
            if (active[i].tenant_id == tid) { found = &active[i]; break; }
        }
        if (!found) continue;

        uint64_t safe_cap = (uint64_t)found->quota.max_qp_per_tenant +
                            (uint64_t)found->quota.max_mr_per_tenant +
                            (found->quota.max_cq_per_tenant ? found->quota.max_cq_per_tenant : 16ULL) +
                            (found->quota.max_pd_per_tenant ? found->quota.max_pd_per_tenant : 4ULL);
        if (safe_cap == 0) safe_cap = 1;

        if (last_synced_cgroup_valid[tid] && last_synced_cgroup_cap[tid] == safe_cap)
            continue;

        char path[512];
        int n = snprintf(path, sizeof(path), "/sys/fs/cgroup/rdma%s/rdma.max", prefix);
        if (n < 0 || (size_t)n >= sizeof(path)) continue;

        FILE *fp = fopen(path, "w");
        if (!fp) continue;
        int rc = fprintf(fp, "%s hca_handle=max hca_object=%llu\n", dev, (unsigned long long)safe_cap);
        int frc = fclose(fp);
        if (rc > 0 && frc == 0) {
            last_synced_cgroup_cap[tid] = safe_cap;
            last_synced_cgroup_valid[tid] = 1;
            fprintf(stderr, "[CGROUP_SYNC] tenant=%u cgroup=%s dev=%s hca_object=%llu\n",
                    tid, prefix, dev, (unsigned long long)safe_cap);
        }
    }
}

static void reap_dead_bindings(void) {
    mtrdma_binding_entry_t pending[ MTRDMA_MAX_BINDINGS ];
    size_t count = mtrdma_binding_reap_dead(pending, MTRDMA_MAX_BINDINGS);
    for (size_t i = 0; i < count; i++) pending_add(&pending[i]);
    pending_warn_timeouts();
}

static const char *control_socket_path(void) {
    const char *path = getenv("MTRDMA_CONTROL_SOCKET");
    return path && path[0] ? path : CONTROL_SOCKET_DEFAULT;
}

static void stop_handler(int sig) { (void)sig; running = 0; }

static int create_control_socket(void) {
    int fd;
    struct sockaddr_un addr;
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    unlink(control_socket_path());
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", control_socket_path());
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(fd, 16) < 0) {
        close(fd); return -1;
    }
    chmod(control_socket_path(), 0660);
    return fd;
}

static int reply(int fd, int ok, const char *message) {
    char out[4096];
    int n = snprintf(out, sizeof(out), "%s %s\n", ok ? "OK" : "ERR", message ? message : "");
    return send(fd, out, (size_t)n, 0) == n ? 0 : -1;
}

static uint64_t monotonic_time_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void handle_control_client(int fd) {
    char line[BUFFER_SIZE], command[32], arg[512];
    unsigned int tenant, qp, mr, mem_mb;
    ssize_t n = recv(fd, line, sizeof(line) - 1, 0);
    if (n <= 0) { close(fd); return; }
    line[n] = '\0';
    int recover_pid = 0;
    uint64_t recover_start = 0;
    if (sscanf(line, "%31s %u %d %" SCNu64, command, &tenant, &recover_pid, &recover_start) == 4 &&
        strcmp(command, "RECOVER_PENDING") == 0) {
        struct ucred cred;
        socklen_t cred_size = sizeof(cred);
        int index = pending_find((pid_t)recover_pid, recover_start);
        if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &cred_size) != 0 || cred.uid != 0) {
            reply(fd, 0, "root required");
        } else if (index < 0 || !pending_reclaims[index].timeout_warned ||
                   pending_reclaims[index].binding.tenant_id != tenant) {
            reply(fd, 0, "matching timed-out identity not found");
        } else {
            pending_reclaims[index].timeout_warned = 0;
            fprintf(stderr, "[RECOVERY] operator_retry tenant=%u pid=%d start=%" PRIu64 "\n",
                    tenant, recover_pid, recover_start);
            /* Retry the existing kernel-zero, cgroup-zero and identity gates;
             * an operator acknowledgement is never permission to skip them. */
            reconcile_kernel_ledger();
            if (pending_reclaims[index].active) {
                pending_reclaims[index].timeout_warned = 1;
                reply(fd, 0, "recovery gates failed; charge retained");
            } else reply(fd, 1, "safely recovered");
        }
    } else if (sscanf(line, "%31s %511s %u", command, arg, &tenant) == 3 &&
        strcmp(command, "BIND_PREFIX") == 0) {
        reply(fd, mtrdma_binding_set_prefix(arg, tenant) == 0, "binding updated");
    } else if (sscanf(line, "%31s %511s", command, arg) == 2 &&
               strcmp(command, "UNBIND_PREFIX") == 0) {
        reply(fd, mtrdma_binding_remove_prefix(arg) == 0, "binding removed");
    } else if (sscanf(line, "%31s", command) == 1 && strcmp(command, "LIST_BINDINGS") == 0) {
        char bindings[4096] = {0};
        if (mtrdma_binding_list_prefixes(bindings, sizeof(bindings)) < 0) reply(fd, 0, "list failed");
        else send(fd, bindings, strlen(bindings), 0);
    } else if (sscanf(line, "%31s %u", command, &tenant) == 2 &&
               strcmp(command, "DELETE") == 0) {
        reply(fd, tenant_delete(tenant) == 0, "tenant deleted");
    } else if (sscanf(line, "%31s %u %u %u %u", command, &tenant,
                      &qp, &mr, &mem_mb) == 5 &&
               strcmp(command, "UPDATE_QUOTA") == 0) {
        tenant_info_t info;
        tenant_quota_t quota;
        if (tenant_get_info(tenant, &info) != 0) {
            reply(fd, 0, "tenant not found");
        } else {
            quota = info.quota;
            quota.max_qp_per_tenant = qp;
            quota.max_mr_per_tenant = mr;
            quota.max_memory_per_tenant = (uint64_t)mem_mb * 1024ULL * 1024ULL;
            if (tenant_update_quota(tenant, &quota) != 0) {
                reply(fd, 0, "quota update failed");
            } else {
                pthread_mutex_lock(&g_quota_mutex);
                quota_baselines[tenant].quota = quota;
                quota_baselines[tenant].valid = 1;
                pthread_mutex_unlock(&g_quota_mutex);
                fprintf(stderr,
                        "[POLICY] quota_updated tenant=%u qp=%u mr=%u memory_mb=%u"
                        " monotonic_ns=%" PRIu64 "\n",
                        tenant, qp, mr, mem_mb, monotonic_time_ns());
                reply(fd, 1, "quota updated in place");
            }
        }
    } else {
        reply(fd, 0, "unknown command");
    }
    close(fd);
}

/* Periodic maintenance moved off the main loop (plan b): the accept loop
 * must never wait behind kernel collection, cgroup I/O, or a reclaim that
 * blocks on a tenant lock held by a stopped process.  Exits when `running`
 * is cleared so main can join it. */
static void *daemon_worker_main(void *arg) {
    (void)arg;
    struct timespec last_reconcile = {0};
    struct timespec last_policy_heartbeat = {0};
    int reconcile_disabled = 0;
    const char *disable_reconcile = getenv("MTRDMA_RECONCILE_DISABLE");
    reconcile_disabled = disable_reconcile && strcmp(disable_reconcile, "1") == 0;
    while (running) {
        reap_dead_bindings();
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (!reconcile_disabled && (last_reconcile.tv_sec == 0 ||
            now.tv_sec - last_reconcile.tv_sec >= 1)) {
            reconcile_kernel_ledger();
            sync_kernel_cgroup_limits();
            last_reconcile = now;
        }
        if (last_policy_heartbeat.tv_sec == 0 ||
            now.tv_sec - last_policy_heartbeat.tv_sec >= 1) {
            reassert_policy_table();
            last_policy_heartbeat = now;
        }
        struct timespec tick = {0, 100 * 1000 * 1000};
        nanosleep(&tick, NULL);
    }
    return NULL;
}

int main(int argc, char **argv) {
    int binding_fd;
    tenant_shared_memory_t *tenant_shm;
    (void)argc; (void)argv;
    const char *pending_timeout = getenv("MTRDMA_GC_PENDING_TIMEOUT_SEC");
    if (pending_timeout && pending_timeout[0]) {
        char *end = NULL;
        unsigned long parsed = strtoul(pending_timeout, &end, 10);
        if (end && *end == '\0' && parsed >= 1 && parsed <= 86400)
            pending_reclaim_timeout_sec = (unsigned int)parsed;
    }
    if (geteuid() != 0) {
        fprintf(stderr, "tenant_manager_daemon must run as root\n");
        return 1;
    }
    signal(SIGTERM, stop_handler);
    signal(SIGINT, stop_handler);
    if (shm_init() != 0) {
        fprintf(stderr, "process resource shared memory initialization failed\n");
        return 1;
    }
    if (tenant_shm_init() != 0) {
        fprintf(stderr, "tenant shared memory initialization failed\n");
        return 1;
    }
    tenant_shm = tenant_shm_get_ptr();
    if (tenant_shm) {
        /* Robust mutex: if a previous holder died while locked, this
         * acquire/release recovers via EOWNERDEAD instead of resetting a word. */
        tenant_shm_lock(tenant_shm);
        tenant_shm_unlock(tenant_shm);
        fprintf(stderr, "[RECOVERY] tenant ledger lock recovered/verified at startup\n");
    }
    if (tenant_policy_migrate_legacy() != 0) {
        fprintf(stderr, "tenant policy migration/initialization failed\n");
        return 1;
    }
    binding_fd = mtrdma_binding_server_init();
    control_fd = create_control_socket();
    if (binding_fd < 0 || control_fd < 0) {
        fprintf(stderr, "identity/control socket initialization failed\n");
        if (control_fd >= 0) close(control_fd);
        mtrdma_binding_server_close();
        return 1;
    }
    fprintf(stderr, "tenant manager ready: control=%s registration=%s reconciliation=%s\n",
            control_socket_path(), MTRDMA_BINDING_SOCKET,
            getenv("MTRDMA_RECONCILE_DISABLE") &&
            strcmp(getenv("MTRDMA_RECONCILE_DISABLE"), "1") == 0 ? "disabled" : "enabled");
    /* Plan b: all periodic maintenance (reap/reconcile/cgroup sync/policy
     * heartbeat) runs on the worker thread; the main loop only serves
     * accept() so a stopped holder or slow kernel collection can never
     * delay binding/control responses. */
    if (pthread_create(&g_worker_thread, NULL, daemon_worker_main, NULL) != 0) {
        fprintf(stderr, "maintenance worker thread creation failed\n");
        close(control_fd);
        unlink(control_socket_path());
        mtrdma_binding_server_close();
        return 1;
    }
    while (running) {
        fd_set fds;
        struct timeval timeout = {.tv_sec = 1, .tv_usec = 0};
        int maxfd = control_fd > binding_fd ? control_fd : binding_fd;
        FD_ZERO(&fds); FD_SET(control_fd, &fds); FD_SET(binding_fd, &fds);
        int ready = select(maxfd + 1, &fds, NULL, NULL, &timeout);
        if (ready < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (ready == 0) continue;
        if (FD_ISSET(control_fd, &fds)) {
            int fd = accept(control_fd, NULL, NULL);
            if (fd >= 0) handle_control_client(fd);
        }
        if (FD_ISSET(binding_fd, &fds)) {
            int fd = accept(binding_fd, NULL, NULL);
            if (fd >= 0) mtrdma_binding_server_handle(fd);
        }
    }
    running = 0;
    pthread_join(g_worker_thread, NULL);
    close(control_fd);
    unlink(control_socket_path());
    mtrdma_binding_server_close();
    return 0;
}
