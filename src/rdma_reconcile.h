#ifndef MTRDMA_RDMA_RECONCILE_H
#define MTRDMA_RDMA_RECONCILE_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define MTRDMA_RDMA_MAX_PID_ROWS 8192

typedef struct {
    pid_t pid;                 /* kernel RES_PID (task/TID) */
    uint64_t qp_count;
    uint64_t mr_count;
    uint64_t cq_count;
    uint64_t pd_count;
    uint64_t mr_bytes;
} mtrdma_rdma_pid_usage_t;

/* Return a complete QP/MR snapshot or -1; partial snapshots are rejected. */
int mtrdma_rdma_collect(mtrdma_rdma_pid_usage_t *rows, size_t capacity,
                        size_t *row_count);

#endif
