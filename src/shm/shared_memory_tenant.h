#include <pthread.h>
#ifndef SHARED_MEMORY_TENANT_H
#define SHARED_MEMORY_TENANT_H

#include <stdint.h>
#include <sys/types.h>
#include <stdbool.h>
#include "shared_memory.h"

// 最大租户数
#define MAX_TENANTS 1024
#define TENANT_NAME_MAX 64
#define TENANT_SHM_NAME "/rdma_intercept_tenant_shm_v5"
#define TENANT_SHM_LAYOUT_MAGIC 0x4d545348U
#define TENANT_SHM_LAYOUT_VERSION 5U
#define TENANT_POLICY_SHM_NAME "/mtrdma_tenant_policy_v1"
#define TENANT_POLICY_MAGIC 0x4d54504fU
#define TENANT_POLICY_VERSION 1U

#ifdef MTRDMA_ACCOUNTING_TRACE
extern __thread const void *mtrdma_tenant_trace_handle;
#endif

// 租户状态
enum tenant_status {
    TENANT_STATUS_INACTIVE = 0,  // 未激活
    TENANT_STATUS_ACTIVE = 1,    // 激活
    TENANT_STATUS_SUSPENDED = 2, // 暂停
};

// 租户资源配额
typedef struct {
    uint32_t max_qp_per_tenant;      // 每租户最大QP数
    uint32_t max_mr_per_tenant;      // 每租户最大MR数
    uint64_t max_memory_per_tenant;  // 每租户最大内存
    uint32_t max_cq_per_tenant;      // 每租户最大CQ数
    uint32_t max_pd_per_tenant;      // 每租户最大PD数
} tenant_quota_t;

/* Quotas are published through a separate root-owned object.  The sequence
 * protects readers from observing a partially published policy update. */
typedef struct {
    uint64_t sequence;
    uint32_t valid;
    tenant_quota_t quota;
} tenant_policy_entry_t;

typedef struct {
    uint32_t magic;
    uint32_t version;
    tenant_policy_entry_t entries[MAX_TENANTS];
} tenant_policy_table_t;

// 租户资源使用统计
typedef struct {
    int qp_count;
    int mr_count;                 /* committed + in-flight MR charges */
    int cq_count;
    int pd_count;
    uint64_t memory_used;         /* committed + in-flight MR bytes */
    uint64_t total_qp_creates;
    uint64_t total_qp_destroys;
    uint64_t total_mr_regs;
    uint64_t total_mr_deregs;
    uint32_t mr_inflight_count;   /* reserved, provider call not yet committed */
    uint32_t mr_inflight_padding;
    uint64_t mr_inflight_bytes;
    uint32_t qp_inflight_count;   /* reserved, provider call not yet committed */
    uint32_t qp_inflight_padding;
    uint32_t cq_inflight_count;
    uint32_t pd_inflight_count;
    /* Destroy calls admitted to the provider but not yet committed to the
     * ledger.  The object's charge is still included in qp_count/mr_count/...;
     * these markers tell reconciliation to add it on top of the kernel count
     * so a provider destroy cannot be decremented twice. */
    uint32_t qp_pending_destroy_count;
    uint32_t qp_pending_destroy_padding;
    uint32_t mr_pending_destroy_count;
    uint32_t mr_pending_destroy_padding;
    uint32_t cq_pending_destroy_count;
    uint32_t cq_pending_destroy_padding;
    uint32_t pd_pending_destroy_count;
    uint32_t pd_pending_destroy_padding;
    uint64_t mr_pending_destroy_bytes;
} tenant_resource_usage_t;

// 租户信息结构
typedef struct {
    uint32_t tenant_id;                          // 租户ID
    char tenant_name[TENANT_NAME_MAX];           // 租户名称
    enum tenant_status status;                   // 租户状态
    tenant_quota_t quota;                        // 资源配额
    tenant_resource_usage_t usage;               // 资源使用
    time_t created_at;                           // 创建时间
    time_t last_active_at;                       // 最后活跃时间
    uint32_t process_count;                      // 关联的进程数
    pid_t processes[MAX_PROCESSES];              // 关联的进程列表
    uint64_t accounting_sequence;             // rejects stale netlink write-back
} tenant_info_t;

// 进程到租户的映射
typedef struct {
    pid_t pid;           // 进程ID
    uint32_t tenant_id;  // 租户ID
    time_t mapped_at;    // 映射时间
    uint64_t start_time; // /proc 启动时间，防止 PID 复用
    uint32_t reserved_qp;
    uint32_t reserved_mr;
    uint64_t reserved_bytes;
    uint32_t pending_qp;
    uint32_t pending_mr;
    uint32_t pending_cq;
    uint32_t pending_pd;
    uint64_t pending_bytes;
    uint32_t row_seq;    /* odd while metadata writer updates this row */
    uint32_t row_padding;
} pid_tenant_mapping_t;

// 租户共享内存数据结构
typedef struct {
    uint32_t layout_magic;
    uint32_t layout_version;

    // 租户信息数组
    tenant_info_t tenants[MAX_TENANTS];
    
    // 进程到租户的映射
    pid_tenant_mapping_t pid_mappings[MAX_PROCESSES];
    
    // 全局租户统计
    uint32_t active_tenant_count;
    uint32_t total_process_count;
    
    // 同步机制
    pthread_mutex_t tenant_shm_mutex;
    /* Per-tenant critical sections: a stuck tenant cannot block another. */
    pthread_mutex_t tenant_locks[MAX_TENANTS];
    struct tenant_undo {
        int dirty, slot;
        tenant_resource_usage_t usage;
        pid_tenant_mapping_t owner;
    } undo[MAX_TENANTS];
    
    // 数据版本号
    volatile uint64_t version;
    
    // 最后更新时间
    uint64_t last_update_time;
} tenant_shared_memory_t;

// ========== 租户管理API ==========

/**
 * 初始化租户共享内存
 * @return 0成功，-1失败
 */
int tenant_shm_init(void);
int tenant_merge_process_inflight(pid_t pid, uint64_t start_time,
                                  resource_usage_t *usage);
/* Daemon-only migration/reassert APIs; callers must run as root. */
int tenant_policy_migrate_legacy(void);
int tenant_policy_reassert(uint32_t tenant_id, const tenant_quota_t *quota);
int tenant_policy_get_quota(uint32_t tenant_id, tenant_quota_t *quota);

/**
 * 销毁租户共享内存
 * @return 0成功，-1失败
 */
int tenant_shm_destroy(void);

/**
 * 获取租户共享内存指针
 * @return 共享内存数据指针，NULL表示失败
 */
tenant_shared_memory_t* tenant_shm_get_ptr(void);

/**
 * 加锁
 * @param data 共享内存数据指针
 */
void tenant_shm_lock(tenant_shared_memory_t* data);

/**
 * 解锁
 * @param data 共享内存数据指针
 */
void tenant_shm_unlock(tenant_shared_memory_t* data);

/* Tenant-scoped lock APIs used by covered resource paths. */
void tenant_lock(tenant_shared_memory_t* data, uint32_t tenant_id);
void tenant_unlock(tenant_shared_memory_t* data, uint32_t tenant_id);

/**
 * 创建租户
 * @param tenant_id 租户ID
 * @param name 租户名称
 * @param quota 资源配额
 * @return 0成功，-1失败
 */
int tenant_create(uint32_t tenant_id, const char *name, const tenant_quota_t *quota);

/**
 * 删除租户
 * @param tenant_id 租户ID
 * @return 0成功，-1失败
 */
int tenant_delete(uint32_t tenant_id);

/**
 * 获取租户信息
 * @param tenant_id 租户ID
 * @param info 输出参数，租户信息
 * @return 0成功，-1失败
 */
int tenant_get_info(uint32_t tenant_id, tenant_info_t *info);

/**
 * 设置租户状态
 * @param tenant_id 租户ID
 * @param status 新状态
 * @return 0成功，-1失败
 */
int tenant_set_status(uint32_t tenant_id, enum tenant_status status);

/**
 * 更新租户配额
 * @param tenant_id 租户ID
 * @param quota 新配额
 * @return 0成功，-1失败
 */
int tenant_update_quota(uint32_t tenant_id, const tenant_quota_t *quota);

/**
 * 将进程绑定到租户
 * @param pid 进程ID
 * @param tenant_id 租户ID
 * @return 0成功，-1失败
 */
int tenant_bind_process(pid_t pid, uint32_t tenant_id);
int tenant_bind_process_identity(pid_t pid, uint64_t start_time,
                                 uint32_t tenant_id);

/**
 * 解除进程与租户的绑定
 * @param pid 进程ID
 * @return 0成功，-1失败
 */
int tenant_unbind_process(pid_t pid);
int tenant_unbind_process_identity(pid_t pid, uint64_t start_time);

/**
 * 获取进程所属的租户ID
 * @param pid 进程ID
 * @param tenant_id 输出参数，租户ID
 * @return 0成功，-1失败
 */
int tenant_get_process_tenant(pid_t pid, uint32_t *tenant_id);

/**
 * 更新租户资源使用
 * @param tenant_id 租户ID
 * @param usage 资源使用情况
 * @return 0成功，-1失败
 */
int tenant_update_resource_usage(uint32_t tenant_id, const tenant_resource_usage_t *usage);
int tenant_adjust_resource_count(uint32_t tenant_id, int resource_type, int delta);
int tenant_adjust_memory_usage(uint32_t tenant_id, int64_t delta_bytes);
int tenant_release_mr(uint32_t tenant_id, uint64_t length);
/* Three-phase destroy accounting: begin before the provider destroy call,
 * finish after the provider confirms removal, abort if the provider fails.
 * The charge stays in the ledger (conservatively) until finish. */
int tenant_begin_destroy_qp(uint32_t tenant_id);
int tenant_finish_destroy_qp(uint32_t tenant_id);
int tenant_abort_destroy_qp(uint32_t tenant_id);
int tenant_begin_destroy_mr(uint32_t tenant_id, uint64_t length);
int tenant_finish_destroy_mr(uint32_t tenant_id, uint64_t length);
int tenant_abort_destroy_mr(uint32_t tenant_id, uint64_t length);
int tenant_begin_destroy_cq(uint32_t tenant_id);
int tenant_finish_destroy_cq(uint32_t tenant_id);
int tenant_abort_destroy_cq(uint32_t tenant_id);
int tenant_begin_destroy_pd(uint32_t tenant_id);
int tenant_finish_destroy_pd(uint32_t tenant_id);
int tenant_abort_destroy_pd(uint32_t tenant_id);
int tenant_commit_qp_allocation(uint32_t tenant_id);
int tenant_rollback_qp_allocation(uint32_t tenant_id);
int tenant_reclaim_process_usage(uint32_t tenant_id,
                                 const tenant_resource_usage_t *dead_usage);
int tenant_reclaim_process_pending(uint32_t tenant_id, pid_t pid,
                                   uint64_t start_time);
int tenant_reconcile_resource_usage(uint32_t tenant_id, int qp_count,
                                    int mr_count, int cq_count, int pd_count,
                                    uint64_t memory_used,
                                    uint64_t expected_sequence);
/* Non-blocking variant for background reconcilers: returns -3 (EBUSY) when
 * some process holds the tenant lock, so the caller can skip this tenant for
 * one pass instead of stalling on a stopped holder.  -2 semantics unchanged. */
int tenant_reconcile_resource_usage_trylock(uint32_t tenant_id, int qp_count,
                                            int mr_count, int cq_count,
                                            int pd_count, uint64_t memory_used,
                                            uint64_t expected_sequence);
int tenant_trylock(tenant_shared_memory_t* data, uint32_t tenant_id);
int tenant_rebuild_global_usage_snapshot(void);

/**
 * 获取租户资源使用
 * @param tenant_id 租户ID
 * @param usage 输出参数，资源使用情况
 * @return 0成功，-1失败
 */
int tenant_get_resource_usage(uint32_t tenant_id, tenant_resource_usage_t *usage);

/**
 * 检查租户资源限制
 * @param tenant_id 租户ID
 * @param resource_type 资源类型（0=QP, 1=MR, 2=Memory）
 * @param requested_amount 请求的资源量
 * @return true超出限制，false未超出
 */
bool tenant_check_resource_limit(uint32_t tenant_id, int resource_type, uint32_t requested_amount);

/**
 * 原子方式尝试分配一个QP（检查配额 + 递增计数在同一锁中完成）
 * @param tenant_id 租户ID
 * @return true分配成功（配额未超），false配额已满
 */
bool tenant_try_allocate_qp(uint32_t tenant_id);

/* MR reservation is a single locked count+byte operation. Commit only clears
 * the in-flight portion; rollback releases both the charge and in-flight portion. */
bool tenant_try_allocate_mr(uint32_t tenant_id, uint64_t length);
int tenant_commit_mr_allocation(uint32_t tenant_id, uint64_t length);
int tenant_rollback_mr_allocation(uint32_t tenant_id, uint64_t length);

bool tenant_try_allocate_cq(uint32_t tenant_id);
bool tenant_try_allocate_pd(uint32_t tenant_id);
int tenant_commit_cq_allocation(uint32_t tenant_id);
int tenant_rollback_cq_allocation(uint32_t tenant_id);
int tenant_commit_pd_allocation(uint32_t tenant_id);
int tenant_rollback_pd_allocation(uint32_t tenant_id);

typedef struct {
    uint32_t qp;
    uint32_t cq;
    uint32_t mr;
    uint32_t pd;
    uint64_t mem_bytes;
} tenant_bundle_req_t;

bool tenant_try_allocate_bundle(uint32_t tenant_id, const tenant_bundle_req_t *req);
int tenant_release_bundle(uint32_t tenant_id, const tenant_bundle_req_t *req);

/**
 * 获取所有活跃租户列表
 * @param tenants 输出参数，租户信息数组
 * @param max_count 最大返回数量
 * @return 实际返回的租户数量
 */
int tenant_get_active_list(tenant_info_t *tenants, int max_count);

/**
 * 打印所有租户信息（调试用）
 */
void tenant_print_all(void);

/**
 * 获取租户统计信息
 * @param tenant_id 租户ID
 * @param total_qp_creates 输出参数，总QP创建数
 * @param total_mr_regs 输出参数，总MR注册数
 * @return 0成功，-1失败
 */
int tenant_get_statistics(uint32_t tenant_id, uint64_t *total_qp_creates, uint64_t *total_mr_regs);

#endif // SHARED_MEMORY_TENANT_H
