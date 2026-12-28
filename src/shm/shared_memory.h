#ifndef SHARED_MEMORY_H
#define SHARED_MEMORY_H

#include <pthread.h>
#include <stdint.h>
#include <sys/types.h>

#define MAX_PROCESSES 1024
#define SHM_NAME "/rdma_intercept_shm_v4"
#define SHM_SIZE 4096
#define SHM_LAYOUT_MAGIC 0x4d545348U /* MTSH */
#define SHM_LAYOUT_VERSION 4U

// 资源使用情况结构
typedef struct {
    int qp_count;
    int mr_count;                 /* committed + in-flight MR charges */
    uint64_t memory_used;         /* committed + in-flight MR bytes */
    uint32_t mr_inflight_count;   /* reserved, provider call not yet committed */
    uint32_t mr_inflight_padding;
    uint64_t mr_inflight_bytes;
    uint32_t qp_inflight_count;   /* reserved, provider call not yet committed */
    uint32_t qp_inflight_padding;
    uint32_t cq_inflight_count;
    uint32_t pd_inflight_count;
    /* Destroy-in-flight charges are carried here only so the daemon can
     * reclaim a dead owner's in-flight destroy reservations atomically. */
    uint32_t qp_destroy_inflight;
    uint32_t mr_destroy_inflight;
    uint32_t cq_destroy_inflight;
    uint32_t pd_destroy_inflight;
    uint64_t mr_destroy_inflight_bytes;
} resource_usage_t;

// One lock-free-readable per-process snapshot slot. Writers serialize on the
// per-slot robust mutex (never a cross-tenant lock); readers use a bounded
// seqlock retry and never block on a dead writer.
typedef struct {
    _Atomic uint32_t state;       /* 0 free, 1 claiming, 2 live */
    _Atomic pid_t pid;
    _Atomic uint64_t start_time;
    _Atomic uint32_t seq;
    uint32_t padding;
    resource_usage_t usage;
    pthread_mutex_t writer_lock;
} process_snapshot_slot_t;

typedef struct {
    resource_usage_t stats;
    uint32_t max_global_qp;
    uint32_t max_global_mr;
    uint64_t max_global_memory;
    uint64_t generation;
} global_state_t;

// 共享内存数据结构
typedef struct {
    uint32_t magic;
    uint32_t layout_version;
    /* ((generation << 1) | active_buffer_index), release-published. */
    _Atomic uint64_t global_publish;
    global_state_t global_buf[2];
    process_snapshot_slot_t process_slots[MAX_PROCESSES];
    pthread_mutex_t global_writer_lock;
    uint64_t last_update_time;
} shared_memory_data_t;

// 共享内存操作函数声明

int shm_init(void);
int shm_destroy(void);
shared_memory_data_t* shm_get_ptr(void);

/* Deprecated compatibility stubs: the global spinlock no longer exists.  These
 * never acquire a cross-tenant lock; new code must use the snapshot APIs. */
void shm_lock(shared_memory_data_t* data);
void shm_unlock(shared_memory_data_t* data);

int shm_get_global_resources(resource_usage_t* usage);
int shm_get_process_resources(pid_t pid, resource_usage_t* usage);
int shm_update_global_resources(const resource_usage_t* usage);
int shm_update_process_resources(pid_t pid, const resource_usage_t* usage);
int shm_update_process_resources_identity(pid_t pid, uint64_t start_time,
                                          const resource_usage_t* usage);
int shm_get_process_resources_identity(pid_t pid, uint64_t start_time,
                                       resource_usage_t* usage);
int shm_clear_process_resources_identity(pid_t pid, uint64_t start_time,
                                         resource_usage_t* usage);
int shm_set_global_limits(uint32_t max_qp, uint32_t max_mr, uint64_t max_memory);

#endif // SHARED_MEMORY_H
