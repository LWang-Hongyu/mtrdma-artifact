#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <pthread.h>
#include <sched.h>
#include <limits.h>
#include "shared_memory_tenant.h"

// 共享内存大小
#define TENANT_SHM_SIZE (sizeof(tenant_shared_memory_t))

// 全局共享内存指针
static tenant_shared_memory_t *g_tenant_shm = NULL;
static int g_tenant_shm_fd = -1;
static tenant_policy_table_t *g_tenant_policy = NULL;
static int g_tenant_policy_fd = -1;
static int g_tenant_policy_writable = 0;
#ifdef MTRDMA_ACCOUNTING_TRACE
__thread const void *mtrdma_tenant_trace_handle;
#endif

static int tenant_unbind_process_internal(pid_t pid, uint64_t start_time,
                                          int strict_start_time);

/* Called under the same tenant lock as quota reservation. Ownership therefore
 * survives death after reservation even before the process snapshot is written. */
static pid_tenant_mapping_t *current_owner_locked(tenant_shared_memory_t *shm,
                                                  uint32_t tenant_id) {
    static _Thread_local pid_t cached_pid;
    static _Thread_local uint64_t cached_start;
    pid_t pid = getpid();
    if (pid != cached_pid) {
        char line[4096], *p, *save, *tok;
        FILE *f = fopen("/proc/self/stat", "r");
        if (!f) return NULL;
        if (!fgets(line, sizeof(line), f)) { fclose(f); return NULL; }
        fclose(f);
        p = strrchr(line, ')');
        if (!p) return NULL;
        tok = strtok_r(p + 2, " ", &save);
        for (int field = 3; tok && field < 22; field++) tok = strtok_r(NULL, " ", &save);
        if (!tok) return NULL;
        cached_start = strtoull(tok, NULL, 10);
        cached_pid = pid;
    }
    for (int i = 0; i < MAX_PROCESSES; i++) {
        pid_tenant_mapping_t *p = &shm->pid_mappings[i];
        if (p->pid == pid && p->start_time == cached_start && p->tenant_id == tenant_id)
            return p;
    }
    return NULL;
}

int tenant_merge_process_inflight(pid_t pid, uint64_t start_time,
                                  resource_usage_t *usage) {
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    if (!shm || !usage) return -1;
    tenant_shm_lock(shm);
    for (int i = 0; i < MAX_PROCESSES; i++) {
        pid_tenant_mapping_t *p = &shm->pid_mappings[i];
        if (p->pid != pid || p->start_time != start_time) continue;
        uint32_t sq = usage->qp_inflight_count;
        uint32_t sm = usage->mr_inflight_count;
        uint64_t sb = usage->mr_inflight_bytes;
        usage->qp_count = (usage->qp_count > (int)sq ? usage->qp_count - (int)sq : 0) + p->reserved_qp;
        usage->mr_count = (usage->mr_count > (int)sm ? usage->mr_count - (int)sm : 0) + p->reserved_mr;
        usage->memory_used = (usage->memory_used > sb ? usage->memory_used - sb : 0) + p->reserved_bytes;
        usage->qp_inflight_count = p->reserved_qp;
        usage->mr_inflight_count = p->reserved_mr;
        usage->mr_inflight_bytes = p->reserved_bytes;
        tenant_shm_unlock(shm);
        return 0;
    }
    tenant_shm_unlock(shm);
    return -1;
}

static const char *tenant_shm_name(void) {
    const char *name = getenv("MTRDMA_TENANT_SHM");
    return name && name[0] == '/' ? name : TENANT_SHM_NAME;
}

static const char *tenant_policy_shm_name(void) {
    const char *name = getenv("MTRDMA_POLICY_SHM");
    return name && name[0] == '/' ? name : TENANT_POLICY_SHM_NAME;
}

static int tenant_policy_init(void) {
    struct stat st;
    int daemon_writer = (geteuid() == 0);
    int flags = daemon_writer ? (O_CREAT | O_RDWR) : O_RDONLY;
    g_tenant_policy_fd = shm_open(tenant_policy_shm_name(), flags,
                                  daemon_writer ? 0644 : 0);
    if (g_tenant_policy_fd < 0) {
        perror("[TENANT_POLICY] shm_open failed");
        return -1;
    }
    if (daemon_writer) {
        if (ftruncate(g_tenant_policy_fd, sizeof(*g_tenant_policy)) < 0 ||
            fchown(g_tenant_policy_fd, 0, 0) < 0 ||
            fchmod(g_tenant_policy_fd, 0644) < 0) {
            perror("[TENANT_POLICY] secure object setup failed");
            close(g_tenant_policy_fd);
            g_tenant_policy_fd = -1;
            return -1;
        }
    }
    if (fstat(g_tenant_policy_fd, &st) < 0 ||
        st.st_size < (off_t)sizeof(*g_tenant_policy)) {
        fprintf(stderr, "[TENANT_POLICY] object has invalid size\n");
        close(g_tenant_policy_fd);
        g_tenant_policy_fd = -1;
        return -1;
    }
    g_tenant_policy = mmap(NULL, sizeof(*g_tenant_policy),
                           daemon_writer ? (PROT_READ | PROT_WRITE) : PROT_READ,
                           MAP_SHARED, g_tenant_policy_fd, 0);
    if (g_tenant_policy == MAP_FAILED) {
        perror("[TENANT_POLICY] mmap failed");
        g_tenant_policy = NULL;
        close(g_tenant_policy_fd);
        g_tenant_policy_fd = -1;
        return -1;
    }
    g_tenant_policy_writable = daemon_writer;
    if (daemon_writer &&
        (g_tenant_policy->magic != TENANT_POLICY_MAGIC ||
         g_tenant_policy->version != TENANT_POLICY_VERSION)) {
        memset(g_tenant_policy, 0, sizeof(*g_tenant_policy));
        g_tenant_policy->magic = TENANT_POLICY_MAGIC;
        g_tenant_policy->version = TENANT_POLICY_VERSION;
    }
    if (!daemon_writer &&
        (g_tenant_policy->magic != TENANT_POLICY_MAGIC ||
         g_tenant_policy->version != TENANT_POLICY_VERSION)) {
        fprintf(stderr, "[TENANT_POLICY] object magic/version mismatch\n");
        munmap(g_tenant_policy, sizeof(*g_tenant_policy));
        g_tenant_policy = NULL;
        close(g_tenant_policy_fd);
        g_tenant_policy_fd = -1;
        return -1;
    }
    fprintf(stderr, "[TENANT_POLICY] mapped %s as %s\n",
            tenant_policy_shm_name(), daemon_writer ? "root-writable" : "read-only");
    return 0;
}

static int policy_read_entry(uint32_t tenant_id, tenant_policy_entry_t *out) {
    tenant_policy_entry_t *entry;
    if (!g_tenant_policy || !out || tenant_id >= MAX_TENANTS) return -1;
    entry = &g_tenant_policy->entries[tenant_id];
    for (unsigned int attempt = 0; attempt < 64; attempt++) {
        uint64_t before = __atomic_load_n(&entry->sequence, __ATOMIC_ACQUIRE);
        if (before & 1U) continue;
        out->valid = __atomic_load_n(&entry->valid, __ATOMIC_RELAXED);
        out->quota.max_qp_per_tenant = __atomic_load_n(
            &entry->quota.max_qp_per_tenant, __ATOMIC_RELAXED);
        out->quota.max_mr_per_tenant = __atomic_load_n(
            &entry->quota.max_mr_per_tenant, __ATOMIC_RELAXED);
        out->quota.max_memory_per_tenant = __atomic_load_n(
            &entry->quota.max_memory_per_tenant, __ATOMIC_RELAXED);
        out->quota.max_cq_per_tenant = __atomic_load_n(
            &entry->quota.max_cq_per_tenant, __ATOMIC_RELAXED);
        out->quota.max_pd_per_tenant = __atomic_load_n(
            &entry->quota.max_pd_per_tenant, __ATOMIC_RELAXED);
        uint64_t after = __atomic_load_n(&entry->sequence, __ATOMIC_ACQUIRE);
        if (before == after && !(after & 1U)) return out->valid ? 0 : -1;
    }
    return -1;
}

static int policy_write_entry(uint32_t tenant_id, const tenant_quota_t *quota,
                              int valid) {
    tenant_policy_entry_t *entry;
    uint64_t seq;
    if (!g_tenant_policy || !g_tenant_policy_writable || !quota ||
        tenant_id >= MAX_TENANTS) return -1;
    entry = &g_tenant_policy->entries[tenant_id];
    for (;;) {
        seq = __atomic_load_n(&entry->sequence, __ATOMIC_ACQUIRE);
        if (seq & 1U) {
            sched_yield();
            continue;
        }
        uint64_t expected = seq;
        if (__atomic_compare_exchange_n(&entry->sequence, &expected, seq + 1U,
                                        0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            break;
    }
    __atomic_store_n(&entry->quota.max_qp_per_tenant,
                     quota->max_qp_per_tenant, __ATOMIC_RELAXED);
    __atomic_store_n(&entry->quota.max_mr_per_tenant,
                     quota->max_mr_per_tenant, __ATOMIC_RELAXED);
    __atomic_store_n(&entry->quota.max_memory_per_tenant,
                     quota->max_memory_per_tenant, __ATOMIC_RELAXED);
    __atomic_store_n(&entry->quota.max_cq_per_tenant,
                     quota->max_cq_per_tenant, __ATOMIC_RELAXED);
    __atomic_store_n(&entry->quota.max_pd_per_tenant,
                     quota->max_pd_per_tenant, __ATOMIC_RELAXED);
    __atomic_store_n(&entry->valid, valid ? 1U : 0U, __ATOMIC_RELAXED);
    __atomic_store_n(&entry->sequence, seq + 2U, __ATOMIC_RELEASE);
    return 0;
}

int tenant_policy_get_quota(uint32_t tenant_id, tenant_quota_t *quota) {
    tenant_policy_entry_t snapshot;
    if (!quota || policy_read_entry(tenant_id, &snapshot) != 0) return -1;
    *quota = snapshot.quota;
    return 0;
}

int tenant_policy_reassert(uint32_t tenant_id, const tenant_quota_t *quota) {
    if (policy_write_entry(tenant_id, quota, 1) != 0) return -1;
    return 0;
}

int tenant_policy_migrate_legacy(void) {
    if (!g_tenant_policy_writable || !g_tenant_shm) return -1;
    tenant_shm_lock(g_tenant_shm);
    for (uint32_t id = 1; id < MAX_TENANTS; id++) {
        tenant_info_t *tenant = &g_tenant_shm->tenants[id];
        tenant_policy_entry_t snapshot;
        if (tenant->status == TENANT_STATUS_INACTIVE)
            continue;
        if (policy_read_entry(id, &snapshot) != 0) {
            if (policy_write_entry(id, &tenant->quota, 1) != 0) {
                tenant_shm_unlock(g_tenant_shm);
                return -1;
            }
            fprintf(stderr, "[TENANT_POLICY] migrated legacy quota tenant=%u\n", id);
        }
        memset(&tenant->quota, 0, sizeof(tenant->quota));
    }
    tenant_shm_unlock(g_tenant_shm);
    return 0;
}

// 自旋锁实现
static void spin_lock(volatile int *lock) {
    while (__sync_lock_test_and_set(lock, 1)) {
        while (*lock) {
            __sync_synchronize();
        }
    }
}

static void spin_unlock(volatile int *lock) {
    __sync_lock_release(lock);
}

// 初始化租户共享内存
int tenant_shm_init(void) {
    if (g_tenant_shm != NULL) {
        return 0; // 已经初始化
    }
    
    // Root owns control of object metadata; usage remains deliberately writable
    // by enrolled tenants under the configured deployment boundary.
    g_tenant_shm_fd = shm_open(tenant_shm_name(), O_CREAT | O_RDWR, 0666);
    if (g_tenant_shm_fd < 0) {
        perror("[TENANT_SHM] shm_open failed");
        return -1;
    }
    if (geteuid() == 0 &&
        (fchown(g_tenant_shm_fd, 0, 0) < 0 ||
         fchmod(g_tenant_shm_fd, 0666) < 0)) {
        perror("[TENANT_SHM] set root-owned writable ledger permissions failed");
        close(g_tenant_shm_fd);
        g_tenant_shm_fd = -1;
        return -1;
    }
    
    // 设置共享内存大小
    if (ftruncate(g_tenant_shm_fd, TENANT_SHM_SIZE) < 0) {
        perror("[TENANT_SHM] ftruncate failed");
        close(g_tenant_shm_fd);
        g_tenant_shm_fd = -1;
        return -1;
    }
    
    // 映射共享内存
    g_tenant_shm = mmap(NULL, TENANT_SHM_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, g_tenant_shm_fd, 0);
    if (g_tenant_shm == MAP_FAILED) {
        perror("[TENANT_SHM] mmap failed");
        close(g_tenant_shm_fd);
        g_tenant_shm_fd = -1;
        g_tenant_shm = NULL;
        return -1;
    }

    if (tenant_policy_init() != 0) {
        munmap(g_tenant_shm, TENANT_SHM_SIZE);
        g_tenant_shm = NULL;
        close(g_tenant_shm_fd);
        g_tenant_shm_fd = -1;
        return -1;
    }
    
    // 初始化共享内存（如果是新创建的）
    struct stat shm_stat;
    if (fstat(g_tenant_shm_fd, &shm_stat) == 0 && shm_stat.st_size == TENANT_SHM_SIZE) {
        // 检查是否已经初始化（通过检查version字段）
        if (g_tenant_shm->version == 0) {
            memset(g_tenant_shm, 0, TENANT_SHM_SIZE);
            g_tenant_shm->version = 1;
            g_tenant_shm->last_update_time = time(NULL);
            fprintf(stderr, "[TENANT_SHM] 初始化新的租户共享内存\n");
        } else {
            fprintf(stderr, "[TENANT_SHM] 连接到现有的租户共享内存 (version=%lu)\n", 
                    g_tenant_shm->version);
        }
    }
    
    fprintf(stderr, "[TENANT_SHM] 租户共享内存初始化成功\n");
    return 0;
}

// 销毁租户共享内存
int tenant_shm_destroy(void) {
    if (g_tenant_shm == NULL) {
        return 0;
    }
    
    munmap(g_tenant_shm, TENANT_SHM_SIZE);
    g_tenant_shm = NULL;
    
    if (g_tenant_shm_fd >= 0) {
        close(g_tenant_shm_fd);
        g_tenant_shm_fd = -1;
    }

    if (g_tenant_policy) {
        munmap(g_tenant_policy, sizeof(*g_tenant_policy));
        g_tenant_policy = NULL;
    }
    if (g_tenant_policy_fd >= 0) {
        close(g_tenant_policy_fd);
        g_tenant_policy_fd = -1;
    }
    g_tenant_policy_writable = 0;
    
    shm_unlink(tenant_shm_name());
    
    fprintf(stderr, "[TENANT_SHM] 租户共享内存已销毁\n");
    return 0;
}

// 获取租户共享内存指针
tenant_shared_memory_t* tenant_shm_get_ptr(void) {
    if (g_tenant_shm == NULL) {
        tenant_shm_init();
    }
    return g_tenant_shm;
}

// 加锁
void tenant_shm_lock(tenant_shared_memory_t* data) {
    if (data) {
        spin_lock(&data->tenant_shm_lock);
    }
}

// 解锁
void tenant_shm_unlock(tenant_shared_memory_t* data) {
    if (data) {
        spin_unlock(&data->tenant_shm_lock);
        data->version++;
        data->last_update_time = time(NULL);
    }
}

void tenant_lock(tenant_shared_memory_t* data, uint32_t tenant_id) {
    if (data && tenant_id > 0 && tenant_id < MAX_TENANTS)
        spin_lock(&data->tenant_locks[tenant_id]);
}

void tenant_unlock(tenant_shared_memory_t* data, uint32_t tenant_id) {
    if (data && tenant_id > 0 && tenant_id < MAX_TENANTS) {
        spin_unlock(&data->tenant_locks[tenant_id]);
        __sync_fetch_and_add(&data->version, 1);
        data->last_update_time = time(NULL);
    }
}

// 创建租户
int tenant_create(uint32_t tenant_id, const char *name, const tenant_quota_t *quota) {
    if (tenant_id == 0 || tenant_id >= MAX_TENANTS || !g_tenant_policy_writable) {
        fprintf(stderr, "[TENANT] 无效的租户ID: %u\n", tenant_id);
        return -1;
    }
    
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    if (!shm) {
        return -1;
    }
    
    tenant_shm_lock(shm);
    
    tenant_info_t *tenant = &shm->tenants[tenant_id];
    
    // 检查租户是否已存在
    if (tenant->status != TENANT_STATUS_INACTIVE) {
        fprintf(stderr, "[TENANT] 租户%u已存在\n", tenant_id);
        tenant_shm_unlock(shm);
        return -1;
    }
    
    // 初始化租户信息
    memset(tenant, 0, sizeof(tenant_info_t));
    tenant->tenant_id = tenant_id;
    strncpy(tenant->tenant_name, name ? name : "unnamed", TENANT_NAME_MAX - 1);
    tenant->tenant_name[TENANT_NAME_MAX - 1] = '\0';
    tenant->status = TENANT_STATUS_ACTIVE;
    tenant->created_at = time(NULL);
    tenant->last_active_at = tenant->created_at;
    
    // 设置配额
    if (quota) {
        memcpy(&tenant->quota, quota, sizeof(tenant_quota_t));
    } else {
        // 使用默认配额
        tenant->quota.max_qp_per_tenant = 100;
        tenant->quota.max_mr_per_tenant = 1000;
        tenant->quota.max_memory_per_tenant = 1024ULL * 1024 * 1024; // 1GB
        tenant->quota.max_cq_per_tenant = 100;
        tenant->quota.max_pd_per_tenant = 100;
    }

    if (policy_write_entry(tenant_id, &tenant->quota, 1) != 0) {
        tenant->status = TENANT_STATUS_INACTIVE;
        tenant_shm_unlock(shm);
        return -1;
    }
    memset(&tenant->quota, 0, sizeof(tenant->quota));
    
    shm->active_tenant_count++;
    
    tenant_shm_unlock(shm);
    
    fprintf(stderr, "[TENANT] 租户%u(%s)创建成功\n", tenant_id, tenant->tenant_name);
    return 0;
}

// 删除租户
int tenant_delete(uint32_t tenant_id) {
    if (tenant_id == 0 || tenant_id >= MAX_TENANTS || !g_tenant_policy_writable) {
        return -1;
    }
    
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    if (!shm) {
        return -1;
    }
    
    tenant_shm_lock(shm);
    
    tenant_info_t *tenant = &shm->tenants[tenant_id];
    
    if (tenant->status == TENANT_STATUS_INACTIVE) {
        fprintf(stderr, "[TENANT] 租户%u不存在\n", tenant_id);
        tenant_shm_unlock(shm);
        return -1;
    }
    
    // 清理该租户绑定的所有进程
    for (int i = 0; i < MAX_PROCESSES; i++) {
        if (shm->pid_mappings[i].tenant_id == tenant_id) {
            shm->pid_mappings[i].pid = 0;
            shm->pid_mappings[i].tenant_id = 0;
            shm->total_process_count--;
        }
    }
    
    // 标记租户为未激活
    tenant->status = TENANT_STATUS_INACTIVE;
    tenant->process_count = 0;
    {
        tenant_quota_t empty = {0};
        if (policy_write_entry(tenant_id, &empty, 0) != 0) {
            tenant_shm_unlock(shm);
            return -1;
        }
    }
    
    shm->active_tenant_count--;
    
    tenant_shm_unlock(shm);
    
    fprintf(stderr, "[TENANT] 租户%u已删除\n", tenant_id);
    return 0;
}

// 获取租户信息
int tenant_get_info(uint32_t tenant_id, tenant_info_t *info) {
    if (!info || tenant_id >= MAX_TENANTS) {
        return -1;
    }
    
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    if (!shm) {
        return -1;
    }
    
    tenant_shm_lock(shm);
    
    tenant_info_t *tenant = &shm->tenants[tenant_id];
    memcpy(info, tenant, sizeof(tenant_info_t));
    
    tenant_shm_unlock(shm);
    
    if (tenant_policy_get_quota(tenant_id, &info->quota) != 0) return -1;
    return (info->status != TENANT_STATUS_INACTIVE) ? 0 : -1;
}

// 设置租户状态
int tenant_set_status(uint32_t tenant_id, enum tenant_status status) {
    if (tenant_id >= MAX_TENANTS || !g_tenant_policy_writable) {
        return -1;
    }
    
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    if (!shm) {
        return -1;
    }
    
    tenant_shm_lock(shm);
    
    tenant_info_t *tenant = &shm->tenants[tenant_id];
    
    if (tenant->status == TENANT_STATUS_INACTIVE) {
        tenant_shm_unlock(shm);
        return -1;
    }
    
    tenant->status = status;
    tenant->mr_accounting_sequence++;
    tenant->last_active_at = time(NULL);
    
    tenant_shm_unlock(shm);
    
    fprintf(stderr, "[TENANT] 租户%u状态更新为%d\n", tenant_id, status);
    return 0;
}

// 更新租户配额
int tenant_update_quota(uint32_t tenant_id, const tenant_quota_t *quota) {
    if (!quota || tenant_id >= MAX_TENANTS || !g_tenant_policy_writable) {
        return -1;
    }
    
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    if (!shm) {
        return -1;
    }
    
    tenant_shm_lock(shm);
    
    tenant_info_t *tenant = &shm->tenants[tenant_id];
    
    if (tenant->status == TENANT_STATUS_INACTIVE) {
        tenant_shm_unlock(shm);
        return -1;
    }
    
    if (policy_write_entry(tenant_id, quota, 1) != 0) {
        tenant_shm_unlock(shm);
        return -1;
    }
    tenant->mr_accounting_sequence++;
    tenant->last_active_at = time(NULL);
    
    tenant_shm_unlock(shm);
    
    fprintf(stderr, "[TENANT] 租户%u配额已更新\n", tenant_id);
    return 0;
}

// 将进程绑定到租户
int tenant_bind_process(pid_t pid, uint32_t tenant_id) {
    return tenant_bind_process_identity(pid, 0, tenant_id);
}

int tenant_bind_process_identity(pid_t pid, uint64_t start_time,
                                 uint32_t tenant_id) {
    if (tenant_id >= MAX_TENANTS) {
        return -1;
    }
    
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    if (!shm) {
        return -1;
    }
    
    tenant_shm_lock(shm);
    
    // 检查租户是否有效
    tenant_info_t *tenant = &shm->tenants[tenant_id];
    if (tenant->status != TENANT_STATUS_ACTIVE) {
        fprintf(stderr, "[TENANT] 租户%u未激活\n", tenant_id);
        tenant_shm_unlock(shm);
        return -1;
    }
    
    // 查找或创建 PID + start_time 映射
    int found = -1;
    int empty_slot = -1;
    
    for (int i = 0; i < MAX_PROCESSES; i++) {
        if (shm->pid_mappings[i].pid == pid &&
            shm->pid_mappings[i].start_time == start_time) {
            found = i;
            break;
        }
        if (empty_slot < 0 && shm->pid_mappings[i].pid == 0) {
            empty_slot = i;
        }
    }
    
    /* Keep a different start_time for the same numeric PID in a separate
     * slot. The old identity may be pending RDMA-object reclamation. */
    int idx = (found >= 0) ? found : empty_slot;
    
    if (idx < 0) {
        fprintf(stderr, "[TENANT] PID映射表已满\n");
        tenant_shm_unlock(shm);
        return -1;
    }
    
    // PID reuse is a distinct process identity and retains the old pending row.
    if (found < 0) {
        tenant->process_count++;
        shm->total_process_count++;
    }
    
    // 更新映射
    if (found < 0) memset(&shm->pid_mappings[idx], 0, sizeof(shm->pid_mappings[idx]));
    shm->pid_mappings[idx].pid = pid;
    shm->pid_mappings[idx].tenant_id = tenant_id;
    shm->pid_mappings[idx].mapped_at = time(NULL);
    shm->pid_mappings[idx].start_time = start_time;
    
    // The display list stores numeric PIDs; keep it unique even if an old
    // start_time identity for the same PID remains pending.
    if (found < 0) {
        int listed = 0;
        for (int i = 0; i < MAX_PROCESSES; i++)
            if (tenant->processes[i] == pid) { listed = 1; break; }
        if (!listed) for (int i = 0; i < MAX_PROCESSES; i++) {
            if (tenant->processes[i] == 0) { tenant->processes[i] = pid; break; }
        }
    }
    
    tenant->mr_accounting_sequence++;
    tenant->last_active_at = time(NULL);
    
    tenant_shm_unlock(shm);
    
    fprintf(stderr, "[TENANT] 进程%d绑定到租户%u\n", pid, tenant_id);
    return 0;
}

// 解除进程与租户的绑定
int tenant_unbind_process(pid_t pid) {
    return tenant_unbind_process_internal(pid, 0, 0);
}

int tenant_unbind_process_identity(pid_t pid, uint64_t start_time) {
    return tenant_unbind_process_internal(pid, start_time, 1);
}

static int tenant_unbind_process_internal(pid_t pid, uint64_t start_time,
                                          int strict_start_time) {
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    if (!shm) {
        return -1;
    }
    
    tenant_shm_lock(shm);
    
    // 查找PID映射
    for (int i = 0; i < MAX_PROCESSES; i++) {
        if (shm->pid_mappings[i].pid == pid &&
            (!strict_start_time || shm->pid_mappings[i].start_time == start_time)) {
            uint32_t tenant_id = shm->pid_mappings[i].tenant_id;
            
            // Keep the display PID while another start_time identity for the
            // same PID remains mapped to this tenant.
            tenant_info_t *tenant = &shm->tenants[tenant_id];
            int another_identity = 0;
            for (int j = 0; j < MAX_PROCESSES; j++) {
                if (j != i && shm->pid_mappings[j].pid == pid &&
                    shm->pid_mappings[j].tenant_id == tenant_id) {
                    another_identity = 1;
                    break;
                }
            }
            if (!another_identity) for (int j = 0; j < MAX_PROCESSES; j++) {
                if (tenant->processes[j] == pid) {
                    tenant->processes[j] = 0;
                    break;
                }
            }
            if (tenant->process_count > 0) tenant->process_count--;
            
            // 清除映射
            shm->pid_mappings[i].pid = 0;
            shm->pid_mappings[i].tenant_id = 0;
            shm->pid_mappings[i].start_time = 0;
            shm->pid_mappings[i].reserved_qp = 0;
            shm->pid_mappings[i].reserved_mr = 0;
            shm->pid_mappings[i].reserved_bytes = 0;
            
            if (shm->total_process_count > 0) {
                shm->total_process_count--;
            }
            
            tenant_shm_unlock(shm);
            
            fprintf(stderr, "[TENANT] 进程%d从租户%u解绑\n", pid, tenant_id);
            return 0;
        }
    }
    
    tenant_shm_unlock(shm);
    
    fprintf(stderr, "[TENANT] 进程%d未绑定到任何租户\n", pid);
    return -1;
}

// 获取进程所属的租户ID
int tenant_get_process_tenant(pid_t pid, uint32_t *tenant_id) {
    if (!tenant_id) {
        return -1;
    }
    
    *tenant_id = 0; // 默认租户
    
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    if (!shm) {
        return -1;
    }
    
    tenant_shm_lock(shm);
    
    for (int i = 0; i < MAX_PROCESSES; i++) {
        if (shm->pid_mappings[i].pid == pid) {
            *tenant_id = shm->pid_mappings[i].tenant_id;
            tenant_shm_unlock(shm);
            return 0;
        }
    }
    
    tenant_shm_unlock(shm);
    return -1; // 未找到
}

// 更新租户资源使用
int tenant_update_resource_usage(uint32_t tenant_id, const tenant_resource_usage_t *usage) {
    if (!usage || tenant_id >= MAX_TENANTS) {
        return -1;
    }
    
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    if (!shm) {
        return -1;
    }
    
    tenant_shm_lock(shm);
    
    tenant_info_t *tenant = &shm->tenants[tenant_id];
    
    if (tenant->status != TENANT_STATUS_ACTIVE) {
        tenant_shm_unlock(shm);
        return -1;
    }
#ifdef MTRDMA_ACCOUNTING_TRACE
    int qp_before = tenant->usage.qp_count;
    uint64_t creates_before = tenant->usage.total_qp_creates;
    uint64_t destroys_before = tenant->usage.total_qp_destroys;
#endif
    memcpy(&tenant->usage, usage, sizeof(tenant_resource_usage_t));
    tenant->mr_accounting_sequence++;
    tenant->last_active_at = time(NULL);
    
    tenant_shm_unlock(shm);
#ifdef MTRDMA_ACCOUNTING_TRACE
    if (qp_before != usage->qp_count || mtrdma_tenant_trace_handle) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        uint64_t now_ns = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
        fprintf(stderr,
                "[QPTRACE] ts_ns=%llu pid=%ld tid=%lu event=QP_LEDGER_COMMIT handle=%p tenant=%u ledger_before=%d requested=%d effective_delta=%d destroys_before=%llu destroys_requested=%llu creates_before=%llu creates_requested=%llu\n",
                (unsigned long long)now_ns, (long)getpid(), (unsigned long)pthread_self(),
                mtrdma_tenant_trace_handle, tenant_id, qp_before, usage->qp_count,
                usage->qp_count - qp_before,
                (unsigned long long)destroys_before,
                (unsigned long long)usage->total_qp_destroys,
                (unsigned long long)creates_before,
                (unsigned long long)usage->total_qp_creates);
        fflush(stderr);
    }
#endif
    
    return 0;
}

int tenant_adjust_resource_count(uint32_t tenant_id, int resource_type, int delta) {
    if (tenant_id == 0 || tenant_id >= MAX_TENANTS || delta == 0) return -1;
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    if (!shm) return -1;
    tenant_shm_lock(shm);
    tenant_info_t *tenant = &shm->tenants[tenant_id];
    if (tenant->status != TENANT_STATUS_ACTIVE) {
        tenant_shm_unlock(shm);
        return -1;
    }
    int *counter = NULL;
    switch (resource_type) {
        case 0: counter = &tenant->usage.qp_count; break;
        case 1: counter = &tenant->usage.mr_count; break;
        case 3: counter = &tenant->usage.cq_count; break;
        case 4: counter = &tenant->usage.pd_count; break;
        default:
            tenant_shm_unlock(shm);
            return -1;
    }
#ifdef MTRDMA_ACCOUNTING_TRACE
    int qp_before = tenant->usage.qp_count;
#endif
    *counter += delta;
    if (*counter < 0) *counter = 0;
    if (resource_type == 0) {
        if (delta > 0) tenant->usage.total_qp_creates += (uint64_t)delta;
        else tenant->usage.total_qp_destroys += (uint64_t)(-delta);
    } else if (resource_type == 1) {
        if (delta > 0) tenant->usage.total_mr_regs += (uint64_t)delta;
        else tenant->usage.total_mr_deregs += (uint64_t)(-delta);
    }
    tenant->mr_accounting_sequence++;
    tenant->last_active_at = time(NULL);
#ifdef MTRDMA_ACCOUNTING_TRACE
    int qp_after = tenant->usage.qp_count;
#endif
    tenant_shm_unlock(shm);
#ifdef MTRDMA_ACCOUNTING_TRACE
    if (resource_type == 0 && mtrdma_tenant_trace_handle) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        uint64_t now_ns = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
        fprintf(stderr,
                "[QPTRACE] ts_ns=%llu pid=%ld tid=%lu event=QP_ATOMIC_DELTA handle=%p tenant=%u before=%d delta=%d after=%d\n",
                (unsigned long long)now_ns, (long)getpid(), (unsigned long)pthread_self(),
                mtrdma_tenant_trace_handle, tenant_id, qp_before, delta,
                qp_after);
        fflush(stderr);
    }
#endif
    return 0;
}

int tenant_commit_qp_allocation(uint32_t tenant_id) {
    if (tenant_id == 0 || tenant_id >= MAX_TENANTS) return -1;
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    if (!shm) return -1;
    tenant_lock(shm, tenant_id);
    tenant_info_t *tenant = &shm->tenants[tenant_id];
    pid_tenant_mapping_t *owner = current_owner_locked(shm, tenant_id);
    if (tenant->status != TENANT_STATUS_ACTIVE ||
        tenant->usage.qp_inflight_count == 0 ||
        (owner ? owner->reserved_qp == 0 : geteuid() != 0)) {
        tenant_unlock(shm, tenant_id);
        errno = EIO;
        return -1;
    }
    tenant->usage.qp_inflight_count--;
    if (owner) owner->reserved_qp--;
    tenant->mr_accounting_sequence++;
    tenant->last_active_at = time(NULL);
    tenant_unlock(shm, tenant_id);
    return 0;
}

int tenant_rollback_qp_allocation(uint32_t tenant_id) {
    if (tenant_id == 0 || tenant_id >= MAX_TENANTS) return -1;
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    if (!shm) return -1;
    tenant_lock(shm, tenant_id);
    tenant_info_t *tenant = &shm->tenants[tenant_id];
    pid_tenant_mapping_t *owner = current_owner_locked(shm, tenant_id);
    if (tenant->status != TENANT_STATUS_ACTIVE ||
        tenant->usage.qp_count <= 0 || tenant->usage.qp_inflight_count == 0 ||
        (owner ? owner->reserved_qp == 0 : geteuid() != 0)) {
        tenant_unlock(shm, tenant_id);
        errno = EIO;
        return -1;
    }
    tenant->usage.qp_count--;
    tenant->usage.qp_inflight_count--;
    if (owner) owner->reserved_qp--;
    if (tenant->usage.total_qp_creates > 0) tenant->usage.total_qp_creates--;
    tenant->mr_accounting_sequence++;
    tenant->last_active_at = time(NULL);
    tenant_unlock(shm, tenant_id);
    return 0;
}

int tenant_adjust_memory_usage(uint32_t tenant_id, int64_t delta_bytes) {
    if (tenant_id == 0 || tenant_id >= MAX_TENANTS || delta_bytes == 0) return -1;
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    if (!shm) return -1;
    tenant_lock(shm, tenant_id);
    tenant_info_t *tenant = &shm->tenants[tenant_id];
    if (tenant->status != TENANT_STATUS_ACTIVE) {
        tenant_unlock(shm, tenant_id);
        return -1;
    }
    if (delta_bytes > 0) {
        tenant->usage.memory_used += (uint64_t)delta_bytes;
    } else {
        uint64_t amount = (uint64_t)(-delta_bytes);
        tenant->usage.memory_used = tenant->usage.memory_used > amount
            ? tenant->usage.memory_used - amount : 0;
    }
    tenant->mr_accounting_sequence++;
    tenant->last_active_at = time(NULL);
    tenant_unlock(shm, tenant_id);
    return 0;
}

int tenant_reclaim_process_usage(uint32_t tenant_id,
                                 const tenant_resource_usage_t *dead_usage) {
    if (!dead_usage || tenant_id == 0 || tenant_id >= MAX_TENANTS) return -1;
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    if (!shm) return -1;
    tenant_lock(shm, tenant_id);
    tenant_info_t *tenant = &shm->tenants[tenant_id];
    if (tenant->status != TENANT_STATUS_ACTIVE) {
        tenant_unlock(shm, tenant_id);
        return -1;
    }
    tenant->usage.qp_count = tenant->usage.qp_count > dead_usage->qp_count
        ? tenant->usage.qp_count - dead_usage->qp_count : 0;
    tenant->usage.qp_inflight_count = tenant->usage.qp_inflight_count > dead_usage->qp_inflight_count
        ? tenant->usage.qp_inflight_count - dead_usage->qp_inflight_count : 0;
    tenant->usage.mr_count = tenant->usage.mr_count > dead_usage->mr_count
        ? tenant->usage.mr_count - dead_usage->mr_count : 0;
    tenant->usage.memory_used = tenant->usage.memory_used > dead_usage->memory_used
        ? tenant->usage.memory_used - dead_usage->memory_used : 0;
    tenant->usage.mr_inflight_count = tenant->usage.mr_inflight_count > dead_usage->mr_inflight_count
        ? tenant->usage.mr_inflight_count - dead_usage->mr_inflight_count : 0;
    tenant->usage.mr_inflight_bytes = tenant->usage.mr_inflight_bytes > dead_usage->mr_inflight_bytes
        ? tenant->usage.mr_inflight_bytes - dead_usage->mr_inflight_bytes : 0;
    uint32_t dead_qp_inflight = dead_usage->qp_inflight_count;
    if (dead_qp_inflight > (uint32_t)(dead_usage->qp_count > 0 ? dead_usage->qp_count : 0))
        dead_qp_inflight = (uint32_t)(dead_usage->qp_count > 0 ? dead_usage->qp_count : 0);
    uint32_t dead_qp_committed =
        (uint32_t)(dead_usage->qp_count > 0 ? dead_usage->qp_count : 0) - dead_qp_inflight;
    tenant->usage.total_qp_destroys += dead_qp_committed;
    tenant->usage.total_qp_creates = tenant->usage.total_qp_creates > dead_qp_inflight
        ? tenant->usage.total_qp_creates - dead_qp_inflight : 0;
    uint32_t dead_inflight = dead_usage->mr_inflight_count;
    if (dead_inflight > (uint32_t)(dead_usage->mr_count > 0 ? dead_usage->mr_count : 0))
        dead_inflight = (uint32_t)(dead_usage->mr_count > 0 ? dead_usage->mr_count : 0);
    uint32_t dead_committed = (uint32_t)(dead_usage->mr_count > 0 ? dead_usage->mr_count : 0) - dead_inflight;
    tenant->usage.total_mr_deregs += dead_committed;
    tenant->usage.total_mr_regs = tenant->usage.total_mr_regs > dead_inflight
        ? tenant->usage.total_mr_regs - dead_inflight : 0;
    tenant->mr_accounting_sequence++;
    tenant->last_active_at = time(NULL);
    tenant_unlock(shm, tenant_id);
    return 0;
}

int tenant_reconcile_resource_usage(uint32_t tenant_id, int qp_count,
                                    int mr_count, int cq_count, int pd_count,
                                    uint64_t memory_used,
                                    uint64_t expected_mr_sequence) {
    if (tenant_id == 0 || tenant_id >= MAX_TENANTS ||
        qp_count < 0 || mr_count < 0 || cq_count < 0 || pd_count < 0) return -1;
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    if (!shm) return -1;
    tenant_shm_lock(shm);
    tenant_info_t *tenant = &shm->tenants[tenant_id];
    if (tenant->status != TENANT_STATUS_ACTIVE) {
        tenant_shm_unlock(shm);
        return -1;
    }
    if (tenant->mr_accounting_sequence != expected_mr_sequence) {
        tenant_shm_unlock(shm);
        errno = EAGAIN;
        return -2;
    }
    uint64_t effective_qp = (uint64_t)qp_count + tenant->usage.qp_inflight_count;
    tenant->usage.qp_count = effective_qp > INT_MAX ? INT_MAX : (int)effective_qp;
    uint64_t effective_mr = (uint64_t)mr_count + tenant->usage.mr_inflight_count;
    tenant->usage.mr_count = effective_mr > INT_MAX ? INT_MAX : (int)effective_mr;
    if (tenant->process_count == 0) {
        tenant->usage.cq_inflight_count = 0;
        tenant->usage.pd_inflight_count = 0;
    }
    uint64_t effective_cq = (uint64_t)cq_count + tenant->usage.cq_inflight_count;
    tenant->usage.cq_count = effective_cq > INT_MAX ? INT_MAX : (int)effective_cq;
    uint64_t effective_pd = (uint64_t)pd_count + tenant->usage.pd_inflight_count;
    tenant->usage.pd_count = effective_pd > INT_MAX ? INT_MAX : (int)effective_pd;
    tenant->usage.memory_used = UINT64_MAX - memory_used < tenant->usage.mr_inflight_bytes
        ? UINT64_MAX : memory_used + tenant->usage.mr_inflight_bytes;
    tenant->mr_accounting_sequence++;
    tenant->last_active_at = time(NULL);
    shm->version++;
    shm->last_update_time = (uint64_t)time(NULL);
    tenant_shm_unlock(shm);
    return 0;
}

/* Rebuild the legacy global admission snapshot from tenant usage after
 * kernel reconciliation. Hold the tenant lock while summing; publish under
 * the legacy shared-memory lock used by admission readers. */
int tenant_rebuild_global_usage_snapshot(void) {
    tenant_shared_memory_t *tenant_shm = tenant_shm_get_ptr();
    if (!tenant_shm || !shm_get_ptr()) return -1;

    resource_usage_t total = {0};
    tenant_shm_lock(tenant_shm);
    for (uint32_t id = 1; id < MAX_TENANTS; id++) {
        tenant_info_t *tenant = &tenant_shm->tenants[id];
        if (tenant->status != TENANT_STATUS_ACTIVE) continue;
        if (tenant->usage.qp_count > 0 &&
            total.qp_count <= INT_MAX - tenant->usage.qp_count)
            total.qp_count += tenant->usage.qp_count;
        else if (tenant->usage.qp_count > 0)
            total.qp_count = INT_MAX;
        if (tenant->usage.mr_count > 0 &&
            total.mr_count <= INT_MAX - tenant->usage.mr_count)
            total.mr_count += tenant->usage.mr_count;
        else if (tenant->usage.mr_count > 0)
            total.mr_count = INT_MAX;
        if (UINT64_MAX - total.memory_used < tenant->usage.memory_used)
            total.memory_used = UINT64_MAX;
        else
            total.memory_used += tenant->usage.memory_used;
        if (UINT32_MAX - total.mr_inflight_count < tenant->usage.mr_inflight_count)
            total.mr_inflight_count = UINT32_MAX;
        else
            total.mr_inflight_count += tenant->usage.mr_inflight_count;
        if (UINT64_MAX - total.mr_inflight_bytes < tenant->usage.mr_inflight_bytes)
            total.mr_inflight_bytes = UINT64_MAX;
        else
            total.mr_inflight_bytes += tenant->usage.mr_inflight_bytes;
        if (UINT32_MAX - total.qp_inflight_count < tenant->usage.qp_inflight_count)
            total.qp_inflight_count = UINT32_MAX;
        else
            total.qp_inflight_count += tenant->usage.qp_inflight_count;
    }
    int result = shm_update_global_resources(&total);
    tenant_shm_unlock(tenant_shm);
    return result;
}

// 获取租户资源使用
int tenant_get_resource_usage(uint32_t tenant_id, tenant_resource_usage_t *usage) {
    if (!usage || tenant_id >= MAX_TENANTS) {
        return -1;
    }
    
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    if (!shm) {
        return -1;
    }
    
    tenant_shm_lock(shm);
    
    tenant_info_t *tenant = &shm->tenants[tenant_id];
    
    if (tenant->status != TENANT_STATUS_ACTIVE) {
        tenant_shm_unlock(shm);
        return -1;
    }
    
    memcpy(usage, &tenant->usage, sizeof(tenant_resource_usage_t));
    
    tenant_shm_unlock(shm);
    
    return 0;
}

// 检查租户资源限制
bool tenant_check_resource_limit(uint32_t tenant_id, int resource_type, uint32_t requested_amount) {
    if (tenant_id >= MAX_TENANTS) {
        return false;
    }
    
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    tenant_quota_t quota;
    if (!shm || tenant_policy_get_quota(tenant_id, &quota) != 0) {
        return true; // Missing/unreadable policy must fail closed.
    }
    
    tenant_shm_lock(shm);
    
    tenant_info_t *tenant = &shm->tenants[tenant_id];
    
    if (tenant->status != TENANT_STATUS_ACTIVE) {
        tenant_shm_unlock(shm);
        return true; // 非活跃租户，拒绝请求
    }
    
    bool exceeded = false;
    
    switch (resource_type) {
        case 0: // QP
            if (tenant->usage.qp_count + requested_amount > quota.max_qp_per_tenant) {
                exceeded = true;
            }
            break;
        case 1: // MR
            if (tenant->usage.mr_count + requested_amount > quota.max_mr_per_tenant) {
                exceeded = true;
            }
            break;
        case 2: // Memory
            if (tenant->usage.memory_used + requested_amount > quota.max_memory_per_tenant) {
                exceeded = true;
            }
            break;
        case 3: // CQ
            if (tenant->usage.cq_count + requested_amount > quota.max_cq_per_tenant) {
                exceeded = true;
            }
            break;
        case 4: // PD
            if (tenant->usage.pd_count + requested_amount > quota.max_pd_per_tenant) {
                exceeded = true;
            }
            break;
    }
    
    tenant_shm_unlock(shm);
    
    if (exceeded) {
        fprintf(stderr, "[TENANT] 租户%u超出资源限制(type=%d, request=%u)\n", 
                tenant_id, resource_type, requested_amount);
    }
    
    return exceeded;
}

bool tenant_try_allocate_qp(uint32_t tenant_id) {
    if (tenant_id >= MAX_TENANTS) {
        return false;
    }

    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    tenant_quota_t quota;
    if (!shm || tenant_policy_get_quota(tenant_id, &quota) != 0) {
        return false;
    }

    tenant_lock(shm, tenant_id);
#ifdef MTRDMA_FAULT_INJECTION
    {
        const char *hold = getenv("MTRDMA_TEST_HOLD_TENANT_LOCK");
        if (hold && tenant_id == (uint32_t)strtoul(hold, NULL, 10)) {
            fprintf(stderr, "[FAULT_INJECT] pid=%ld holding tenant=%u lock\n", (long)getpid(), tenant_id);
            fflush(stderr);
            raise(SIGSTOP);
        }
    }
#endif

    tenant_info_t *tenant = &shm->tenants[tenant_id];
    pid_tenant_mapping_t *owner = current_owner_locked(shm, tenant_id);
    if (tenant->status != TENANT_STATUS_ACTIVE || tenant->usage.qp_count < 0 ||
        tenant->usage.qp_count == INT_MAX || tenant->usage.qp_inflight_count == UINT32_MAX ||
        (!owner && geteuid() != 0)) {
        tenant_unlock(shm, tenant_id);
        return false;
    }

    if ((uint32_t)tenant->usage.qp_count >= quota.max_qp_per_tenant) {
        tenant_unlock(shm, tenant_id);
        return false;
    }

    tenant->usage.qp_count++;
    tenant->usage.qp_inflight_count++;
    if (owner) owner->reserved_qp++;
    tenant->usage.total_qp_creates++;
    tenant->mr_accounting_sequence++;
    tenant->last_active_at = time(NULL);

    tenant_unlock(shm, tenant_id);

    return true;
}

bool tenant_try_allocate_mr(uint32_t tenant_id, uint64_t length) {
    if (tenant_id == 0 || tenant_id >= MAX_TENANTS) return false;
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    tenant_quota_t quota;
    if (!shm || tenant_policy_get_quota(tenant_id, &quota) != 0) return false;

    tenant_lock(shm, tenant_id);
    tenant_info_t *tenant = &shm->tenants[tenant_id];
    pid_tenant_mapping_t *owner = current_owner_locked(shm, tenant_id);
    if (tenant->status != TENANT_STATUS_ACTIVE || tenant->usage.mr_count < 0 ||
        tenant->usage.mr_count == INT_MAX || tenant->usage.mr_inflight_count == UINT32_MAX ||
        (!owner && geteuid() != 0)) {
        tenant_unlock(shm, tenant_id);
        return false;
    }
    if ((uint32_t)tenant->usage.mr_count >= quota.max_mr_per_tenant) {
        tenant_unlock(shm, tenant_id);
        return false;
    }
    if (quota.max_memory_per_tenant > 0) {
        if (tenant->usage.memory_used > quota.max_memory_per_tenant ||
            length > quota.max_memory_per_tenant - tenant->usage.memory_used) {
            tenant_unlock(shm, tenant_id);
            return false;
        }
    } else if (UINT64_MAX - tenant->usage.memory_used < length) {
        tenant_unlock(shm, tenant_id);
        return false;
    }
    if (UINT64_MAX - tenant->usage.mr_inflight_bytes < length) {
        tenant_unlock(shm, tenant_id);
        return false;
    }

    tenant->usage.mr_count++;
    tenant->usage.memory_used += length;
    tenant->usage.mr_inflight_count++;
    tenant->usage.mr_inflight_bytes += length;
    if (owner) { owner->reserved_mr++; owner->reserved_bytes += length; }
    tenant->usage.total_mr_regs++;
    tenant->mr_accounting_sequence++;
    tenant->last_active_at = time(NULL);
    tenant_unlock(shm, tenant_id);
    return true;
}

int tenant_commit_mr_allocation(uint32_t tenant_id, uint64_t length) {
    if (tenant_id == 0 || tenant_id >= MAX_TENANTS) return -1;
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    if (!shm) return -1;
    tenant_lock(shm, tenant_id);
    tenant_info_t *tenant = &shm->tenants[tenant_id];
    pid_tenant_mapping_t *owner = current_owner_locked(shm, tenant_id);
    if (tenant->status != TENANT_STATUS_ACTIVE ||
        tenant->usage.mr_inflight_count == 0 ||
        tenant->usage.mr_inflight_bytes < length ||
        (owner ? owner->reserved_mr == 0 || owner->reserved_bytes < length : geteuid() != 0)) {
        tenant_unlock(shm, tenant_id);
        return -1;
    }
    tenant->usage.mr_inflight_count--;
    tenant->usage.mr_inflight_bytes -= length;
    if (owner) { owner->reserved_mr--; owner->reserved_bytes -= length; }
    tenant->mr_accounting_sequence++;
    tenant->last_active_at = time(NULL);
    tenant_unlock(shm, tenant_id);
    return 0;
}

int tenant_rollback_mr_allocation(uint32_t tenant_id, uint64_t length) {
    if (tenant_id == 0 || tenant_id >= MAX_TENANTS) return -1;
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    if (!shm) return -1;
    tenant_lock(shm, tenant_id);
    tenant_info_t *tenant = &shm->tenants[tenant_id];
    pid_tenant_mapping_t *owner = current_owner_locked(shm, tenant_id);
    if (tenant->status != TENANT_STATUS_ACTIVE || tenant->usage.mr_count <= 0 ||
        tenant->usage.memory_used < length || tenant->usage.mr_inflight_count == 0 ||
        tenant->usage.mr_inflight_bytes < length ||
        (owner ? owner->reserved_mr == 0 || owner->reserved_bytes < length : geteuid() != 0)) {
        tenant_unlock(shm, tenant_id);
        return -1;
    }
    tenant->usage.mr_count--;
    tenant->usage.memory_used -= length;
    tenant->usage.mr_inflight_count--;
    tenant->usage.mr_inflight_bytes -= length;
    if (owner) { owner->reserved_mr--; owner->reserved_bytes -= length; }
    if (tenant->usage.total_mr_regs > 0) tenant->usage.total_mr_regs--;
    tenant->mr_accounting_sequence++;
    tenant->last_active_at = time(NULL);
    tenant_unlock(shm, tenant_id);
    return 0;
}

bool tenant_try_allocate_cq(uint32_t tenant_id) {
    if (tenant_id == 0 || tenant_id >= MAX_TENANTS) return false;
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    tenant_quota_t quota;
    if (!shm || tenant_policy_get_quota(tenant_id, &quota) != 0) return false;
    tenant_lock(shm, tenant_id);
    tenant_info_t *tenant = &shm->tenants[tenant_id];
    if (tenant->status != TENANT_STATUS_ACTIVE || tenant->usage.cq_count < 0 ||
        tenant->usage.cq_count == INT_MAX || tenant->usage.cq_inflight_count == UINT32_MAX) {
        tenant_unlock(shm, tenant_id);
        return false;
    }
    if (quota.max_cq_per_tenant > 0 &&
        (uint32_t)tenant->usage.cq_count >= quota.max_cq_per_tenant) {
        tenant_unlock(shm, tenant_id);
        return false;
    }
    tenant->usage.cq_count++;
    tenant->usage.cq_inflight_count++;
    tenant->last_active_at = time(NULL);
    tenant_unlock(shm, tenant_id);
    return true;
}

int tenant_commit_cq_allocation(uint32_t tenant_id) {
    if (tenant_id == 0 || tenant_id >= MAX_TENANTS) return -1;
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    if (!shm) return -1;
    tenant_lock(shm, tenant_id);
    tenant_info_t *tenant = &shm->tenants[tenant_id];
    if (tenant->status == TENANT_STATUS_ACTIVE && tenant->usage.cq_inflight_count > 0)
        tenant->usage.cq_inflight_count--;
    tenant_unlock(shm, tenant_id);
    return 0;
}

int tenant_rollback_cq_allocation(uint32_t tenant_id) {
    if (tenant_id == 0 || tenant_id >= MAX_TENANTS) return -1;
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    if (!shm) return -1;
    tenant_lock(shm, tenant_id);
    tenant_info_t *tenant = &shm->tenants[tenant_id];
    if (tenant->status == TENANT_STATUS_ACTIVE) {
        if (tenant->usage.cq_count > 0) tenant->usage.cq_count--;
        if (tenant->usage.cq_inflight_count > 0) tenant->usage.cq_inflight_count--;
    }
    tenant_unlock(shm, tenant_id);
    return 0;
}

bool tenant_try_allocate_pd(uint32_t tenant_id) {
    if (tenant_id == 0 || tenant_id >= MAX_TENANTS) return false;
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    tenant_quota_t quota;
    if (!shm || tenant_policy_get_quota(tenant_id, &quota) != 0) return false;
    tenant_lock(shm, tenant_id);
    tenant_info_t *tenant = &shm->tenants[tenant_id];
    if (tenant->status != TENANT_STATUS_ACTIVE || tenant->usage.pd_count < 0 ||
        tenant->usage.pd_count == INT_MAX || tenant->usage.pd_inflight_count == UINT32_MAX) {
        tenant_unlock(shm, tenant_id);
        return false;
    }
    if (quota.max_pd_per_tenant > 0 &&
        (uint32_t)tenant->usage.pd_count >= quota.max_pd_per_tenant) {
        tenant_unlock(shm, tenant_id);
        return false;
    }
    tenant->usage.pd_count++;
    tenant->usage.pd_inflight_count++;
    tenant->last_active_at = time(NULL);
    tenant_unlock(shm, tenant_id);
    return true;
}

int tenant_commit_pd_allocation(uint32_t tenant_id) {
    if (tenant_id == 0 || tenant_id >= MAX_TENANTS) return -1;
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    if (!shm) return -1;
    tenant_lock(shm, tenant_id);
    tenant_info_t *tenant = &shm->tenants[tenant_id];
    if (tenant->status == TENANT_STATUS_ACTIVE && tenant->usage.pd_inflight_count > 0)
        tenant->usage.pd_inflight_count--;
    tenant_unlock(shm, tenant_id);
    return 0;
}

int tenant_rollback_pd_allocation(uint32_t tenant_id) {
    if (tenant_id == 0 || tenant_id >= MAX_TENANTS) return -1;
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    if (!shm) return -1;
    tenant_lock(shm, tenant_id);
    tenant_info_t *tenant = &shm->tenants[tenant_id];
    if (tenant->status == TENANT_STATUS_ACTIVE) {
        if (tenant->usage.pd_count > 0) tenant->usage.pd_count--;
        if (tenant->usage.pd_inflight_count > 0) tenant->usage.pd_inflight_count--;
    }
    tenant_unlock(shm, tenant_id);
    return 0;
}

bool tenant_try_allocate_bundle(uint32_t tenant_id, const tenant_bundle_req_t *req) {
    if (!req || tenant_id == 0 || tenant_id >= MAX_TENANTS) return false;
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    tenant_quota_t quota;
    if (!shm || tenant_policy_get_quota(tenant_id, &quota) != 0) return false;

    tenant_lock(shm, tenant_id);
    tenant_info_t *tenant = &shm->tenants[tenant_id];
    pid_tenant_mapping_t *owner = current_owner_locked(shm, tenant_id);
    if (tenant->status != TENANT_STATUS_ACTIVE ||
        tenant->usage.qp_count < 0 || tenant->usage.mr_count < 0 ||
        tenant->usage.cq_count < 0 || tenant->usage.pd_count < 0 ||
        (!owner && geteuid() != 0)) {
        tenant_unlock(shm, tenant_id);
        return false;
    }

    if (quota.max_qp_per_tenant > 0 &&
        (uint64_t)tenant->usage.qp_count + req->qp > quota.max_qp_per_tenant) {
        tenant_unlock(shm, tenant_id);
        return false;
    }
    if (quota.max_mr_per_tenant > 0 &&
        (uint64_t)tenant->usage.mr_count + req->mr > quota.max_mr_per_tenant) {
        tenant_unlock(shm, tenant_id);
        return false;
    }
    if (quota.max_cq_per_tenant > 0 &&
        (uint64_t)tenant->usage.cq_count + req->cq > quota.max_cq_per_tenant) {
        tenant_unlock(shm, tenant_id);
        return false;
    }
    if (quota.max_pd_per_tenant > 0 &&
        (uint64_t)tenant->usage.pd_count + req->pd > quota.max_pd_per_tenant) {
        tenant_unlock(shm, tenant_id);
        return false;
    }
    if (quota.max_memory_per_tenant > 0 &&
        (tenant->usage.memory_used > quota.max_memory_per_tenant ||
         req->mem_bytes > quota.max_memory_per_tenant - tenant->usage.memory_used)) {
        tenant_unlock(shm, tenant_id);
        return false;
    }
    if (UINT64_MAX - tenant->usage.mr_inflight_bytes < req->mem_bytes) {
        tenant_unlock(shm, tenant_id);
        return false;
    }

    tenant->usage.qp_count += (int)req->qp;
    tenant->usage.qp_inflight_count += req->qp;
    tenant->usage.mr_count += (int)req->mr;
    tenant->usage.mr_inflight_count += req->mr;
    tenant->usage.memory_used += req->mem_bytes;
    tenant->usage.mr_inflight_bytes += req->mem_bytes;
    tenant->usage.cq_count += (int)req->cq;
    tenant->usage.cq_inflight_count += req->cq;
    tenant->usage.pd_count += (int)req->pd;
    tenant->usage.pd_inflight_count += req->pd;
    if (owner) {
        owner->reserved_qp += req->qp;
        owner->reserved_mr += req->mr;
        owner->reserved_bytes += req->mem_bytes;
    }
    tenant->usage.total_qp_creates += req->qp;
    tenant->usage.total_mr_regs += req->mr;
    tenant->mr_accounting_sequence++;
    tenant->last_active_at = time(NULL);
    tenant_unlock(shm, tenant_id);
    return true;
}

int tenant_release_bundle(uint32_t tenant_id, const tenant_bundle_req_t *req) {
    if (!req || tenant_id == 0 || tenant_id >= MAX_TENANTS) return -1;
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    if (!shm) return -1;
    tenant_lock(shm, tenant_id);
    tenant_info_t *tenant = &shm->tenants[tenant_id];
    pid_tenant_mapping_t *owner = current_owner_locked(shm, tenant_id);
    if (tenant->status != TENANT_STATUS_ACTIVE) {
        tenant_unlock(shm, tenant_id);
        return -1;
    }
    uint32_t r_qp = req->qp;
    uint32_t r_mr = req->mr;
    uint64_t r_bytes = req->mem_bytes;
    tenant->usage.qp_count = tenant->usage.qp_count > (int)r_qp ? tenant->usage.qp_count - (int)r_qp : 0;
    tenant->usage.qp_inflight_count = tenant->usage.qp_inflight_count > r_qp ? tenant->usage.qp_inflight_count - r_qp : 0;
    tenant->usage.mr_count = tenant->usage.mr_count > (int)r_mr ? tenant->usage.mr_count - (int)r_mr : 0;
    tenant->usage.mr_inflight_count = tenant->usage.mr_inflight_count > r_mr ? tenant->usage.mr_inflight_count - r_mr : 0;
    tenant->usage.memory_used = tenant->usage.memory_used > r_bytes ? tenant->usage.memory_used - r_bytes : 0;
    tenant->usage.mr_inflight_bytes = tenant->usage.mr_inflight_bytes > r_bytes ? tenant->usage.mr_inflight_bytes - r_bytes : 0;
    tenant->usage.cq_count = tenant->usage.cq_count > (int)req->cq ? tenant->usage.cq_count - (int)req->cq : 0;
    tenant->usage.cq_inflight_count = tenant->usage.cq_inflight_count > req->cq ? tenant->usage.cq_inflight_count - req->cq : 0;
    tenant->usage.pd_count = tenant->usage.pd_count > (int)req->pd ? tenant->usage.pd_count - (int)req->pd : 0;
    tenant->usage.pd_inflight_count = tenant->usage.pd_inflight_count > req->pd ? tenant->usage.pd_inflight_count - req->pd : 0;
    if (owner) {
        owner->reserved_qp = owner->reserved_qp > r_qp ? owner->reserved_qp - r_qp : 0;
        owner->reserved_mr = owner->reserved_mr > r_mr ? owner->reserved_mr - r_mr : 0;
        owner->reserved_bytes = owner->reserved_bytes > r_bytes ? owner->reserved_bytes - r_bytes : 0;
    }
    tenant->mr_accounting_sequence++;
    tenant->last_active_at = time(NULL);
    tenant_unlock(shm, tenant_id);
    return 0;
}

// 获取所有活跃租户列表
int tenant_get_active_list(tenant_info_t *tenants, int max_count) {
    if (!tenants || max_count <= 0) {
        return -1;
    }
    
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    if (!shm) {
        return -1;
    }
    
    tenant_shm_lock(shm);
    
    int count = 0;
    for (int i = 0; i < MAX_TENANTS && count < max_count; i++) {
        if (shm->tenants[i].status == TENANT_STATUS_ACTIVE) {
            memcpy(&tenants[count], &shm->tenants[i], sizeof(tenant_info_t));
            if (tenant_policy_get_quota((uint32_t)i, &tenants[count].quota) != 0) {
                tenant_shm_unlock(shm);
                return -1;
            }
            count++;
        }
    }
    
    tenant_shm_unlock(shm);
    
    return count;
}

// 打印所有租户信息
void tenant_print_all(void) {
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    if (!shm) {
        return;
    }
    
    tenant_shm_lock(shm);
    
    fprintf(stderr, "\n========== 租户列表 ==========\n");
    fprintf(stderr, "活跃租户数: %u, 总进程数: %u\n", 
            shm->active_tenant_count, shm->total_process_count);
    fprintf(stderr, "------------------------------\n");
    
    for (int i = 0; i < MAX_TENANTS; i++) {
        tenant_info_t *tenant = &shm->tenants[i];
        if (tenant->status == TENANT_STATUS_ACTIVE) {
            tenant_quota_t quota = {0};
            if (tenant_policy_get_quota((uint32_t)i, &quota) != 0) continue;
            fprintf(stderr, "租户ID: %u\n", tenant->tenant_id);
            fprintf(stderr, "  名称: %s\n", tenant->tenant_name);
            fprintf(stderr, "  状态: %s\n", 
                    tenant->status == TENANT_STATUS_ACTIVE ? "活跃" : 
                    (tenant->status == TENANT_STATUS_SUSPENDED ? "暂停" : "未激活"));
            fprintf(stderr, "  QP: %d/%u\n", tenant->usage.qp_count, quota.max_qp_per_tenant);
            fprintf(stderr, "  MR: %d/%u\n", tenant->usage.mr_count, quota.max_mr_per_tenant);
            fprintf(stderr, "  内存: %llu/%llu bytes\n", 
                    (unsigned long long)tenant->usage.memory_used,
                    (unsigned long long)quota.max_memory_per_tenant);
            fprintf(stderr, "  进程数: %u\n", tenant->process_count);
            fprintf(stderr, "  创建时间: %s", ctime(&tenant->created_at));
        }
    }
    
    fprintf(stderr, "==============================\n\n");
    
    tenant_shm_unlock(shm);
}

// 获取租户统计信息
int tenant_get_statistics(uint32_t tenant_id, uint64_t *total_qp_creates, uint64_t *total_mr_regs) {
    if (!total_qp_creates || !total_mr_regs || tenant_id >= MAX_TENANTS) {
        return -1;
    }
    
    tenant_shared_memory_t *shm = tenant_shm_get_ptr();
    if (!shm) {
        return -1;
    }
    
    tenant_shm_lock(shm);
    
    tenant_info_t *tenant = &shm->tenants[tenant_id];
    
    if (tenant->status != TENANT_STATUS_ACTIVE) {
        tenant_shm_unlock(shm);
        return -1;
    }
    
    *total_qp_creates = tenant->usage.total_qp_creates;
    *total_mr_regs = tenant->usage.total_mr_regs;
    
    tenant_shm_unlock(shm);
    
    return 0;
}
