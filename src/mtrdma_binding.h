#ifndef MTRDMA_BINDING_H
#define MTRDMA_BINDING_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define MTRDMA_BINDING_SOCKET "/tmp/mtrdma_register.sock"
#define MTRDMA_BINDING_CONFIG "/tmp/mtrdma_bindings.conf"
#define MTRDMA_BINDING_SHM_NAME "/rdma_intercept_binding_shm_v1"
#define MTRDMA_BINDING_MAGIC 0x4d545242U /* MTRB */
#define MTRDMA_BINDING_VERSION 1U
#define MTRDMA_MAX_BINDINGS 1024U
#define MTRDMA_CGROUP_PATH_MAX 256U

typedef struct {
    int32_t pid;
    uint32_t tenant_id;
    uint64_t start_time;
    uint64_t generation;
    uint8_t valid;
    uint8_t reserved[7];
    char cgroup_path[MTRDMA_CGROUP_PATH_MAX];
} mtrdma_binding_entry_t;

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t capacity;
    uint32_t reserved;
    uint64_t sequence;
    mtrdma_binding_entry_t entries[MTRDMA_MAX_BINDINGS];
} mtrdma_binding_table_t;

/* Client-side API. The returned mapping is read-only by construction. */
int mtrdma_binding_client_init(void);
int mtrdma_binding_register_current(void);
int mtrdma_binding_current_tenant(uint32_t *tenant_id);
int mtrdma_binding_current_identity(uint32_t *tenant_id, pid_t *pid,
                                   uint64_t *start_time);
int mtrdma_binding_mode_enabled(void);
void mtrdma_binding_client_close(void);

/* Daemon-side API. */
int mtrdma_binding_server_init(void);
int mtrdma_binding_server_socket(void);
int mtrdma_binding_server_handle(int fd);
size_t mtrdma_binding_reap_dead(mtrdma_binding_entry_t *dead, size_t capacity);
int mtrdma_binding_finalize_reclaim(pid_t pid, uint64_t start_time);
int mtrdma_binding_lookup_identity(pid_t pid, uint64_t start_time,
                                   uint32_t *tenant_id);
int mtrdma_binding_lookup_task(pid_t task_pid, pid_t *owner_pid,
                               uint32_t *tenant_id);
void mtrdma_binding_server_close(void);
int mtrdma_binding_set_prefix(const char *prefix, uint32_t tenant_id);
int mtrdma_binding_remove_prefix(const char *prefix);
int mtrdma_binding_list_prefixes(char *buf, size_t len);

#endif
