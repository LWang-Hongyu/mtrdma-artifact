#include <pthread.h>
#ifndef SHARED_MEMORY_TENANT_H
#define SHARED_MEMORY_TENANT_H

#include <stdint.h>
#include <sys/types.h>
#include <stdbool.h>
#include "shared_memory.h"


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


enum tenant_status {
    TENANT_STATUS_INACTIVE = 0,
    TENANT_STATUS_ACTIVE = 1,
    TENANT_STATUS_SUSPENDED = 2,
};


typedef struct {
    uint32_t max_qp_per_tenant;
    uint32_t max_mr_per_tenant;
    uint64_t max_memory_per_tenant;
    uint32_t max_cq_per_tenant;
    uint32_t max_pd_per_tenant;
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


typedef struct {
    uint32_t tenant_id;
    char tenant_name[TENANT_NAME_MAX];
    enum tenant_status status;
    tenant_quota_t quota;
    tenant_resource_usage_t usage;
    time_t created_at;
    time_t last_active_at;
    uint32_t process_count;
    pid_t processes[MAX_PROCESSES];
    uint64_t accounting_sequence;             // rejects stale netlink write-back
} tenant_info_t;


typedef struct {
    pid_t pid;
    uint32_t tenant_id;
    time_t mapped_at;
    uint64_t start_time;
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


typedef struct {
    uint32_t layout_magic;
    uint32_t layout_version;


    tenant_info_t tenants[MAX_TENANTS];


    pid_tenant_mapping_t pid_mappings[MAX_PROCESSES];


    uint32_t active_tenant_count;
    uint32_t total_process_count;


    pthread_mutex_t tenant_shm_mutex;
    /* Per-tenant critical sections: a stuck tenant cannot block another. */
    pthread_mutex_t tenant_locks[MAX_TENANTS];
    struct tenant_undo {
        int dirty, slot;
        tenant_resource_usage_t usage;
        pid_tenant_mapping_t owner;
    } undo[MAX_TENANTS];


    volatile uint64_t version;


    uint64_t last_update_time;
} tenant_shared_memory_t;


int tenant_shm_init(void);
int tenant_merge_process_inflight(pid_t pid, uint64_t start_time,
                                  resource_usage_t *usage);
/* Daemon-only migration/reassert APIs; callers must run as root. */
int tenant_policy_migrate_legacy(void);
int tenant_policy_reassert(uint32_t tenant_id, const tenant_quota_t *quota);
int tenant_policy_get_quota(uint32_t tenant_id, tenant_quota_t *quota);


int tenant_shm_destroy(void);


tenant_shared_memory_t* tenant_shm_get_ptr(void);


void tenant_shm_lock(tenant_shared_memory_t* data);


void tenant_shm_unlock(tenant_shared_memory_t* data);

/* Tenant-scoped lock APIs used by covered resource paths. */
void tenant_lock(tenant_shared_memory_t* data, uint32_t tenant_id);
void tenant_unlock(tenant_shared_memory_t* data, uint32_t tenant_id);


int tenant_create(uint32_t tenant_id, const char *name, const tenant_quota_t *quota);


int tenant_delete(uint32_t tenant_id);


int tenant_get_info(uint32_t tenant_id, tenant_info_t *info);


int tenant_set_status(uint32_t tenant_id, enum tenant_status status);


int tenant_update_quota(uint32_t tenant_id, const tenant_quota_t *quota);


int tenant_bind_process(pid_t pid, uint32_t tenant_id);
int tenant_bind_process_identity(pid_t pid, uint64_t start_time,
                                 uint32_t tenant_id);


int tenant_unbind_process(pid_t pid);
int tenant_unbind_process_identity(pid_t pid, uint64_t start_time);


int tenant_get_process_tenant(pid_t pid, uint32_t *tenant_id);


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


int tenant_get_resource_usage(uint32_t tenant_id, tenant_resource_usage_t *usage);


bool tenant_check_resource_limit(uint32_t tenant_id, int resource_type, uint32_t requested_amount);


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


int tenant_get_active_list(tenant_info_t *tenants, int max_count);


void tenant_print_all(void);


int tenant_get_statistics(uint32_t tenant_id, uint64_t *total_qp_creates, uint64_t *total_mr_regs);

#endif // SHARED_MEMORY_TENANT_H
