#ifndef EBPF_ENHANCED_MONITOR_H
#define EBPF_ENHANCED_MONITOR_H

#include <stdint.h>
#include <stdbool.h>


#define MAX_TENANTS 64
#define MAX_QP_TYPES 4


enum qp_type {
    QP_TYPE_RC = 0,  // Reliable Connection
    QP_TYPE_UC = 1,  // Unreliable Connection
    QP_TYPE_UD = 2,  // Unreliable Datagram
    QP_TYPE_XRC = 3, // Extended Reliable Connection
};


typedef struct {
    int qp_count;
    int mr_count;
    int cq_count;
    int pd_count;
    uint64_t memory_used;
    uint64_t total_qp_creates;
    uint64_t total_qp_destroys;
    uint64_t total_mr_regs;
    uint64_t total_mr_deregs;
} enhanced_resource_usage_t;


typedef struct {
    uint64_t create_qp_lat_total;
    uint64_t reg_mr_lat_total;
    uint64_t create_qp_count;
    uint64_t reg_mr_count;
} perf_stats_t;


typedef struct {
    uint32_t tenant_id;
    enhanced_resource_usage_t usage;
    perf_stats_t perf;
} tenant_resource_t;


typedef struct {
    int process_resources_fd;
    int global_resources_fd;
    int tenant_resources_fd;
    int pid_to_tenant_fd;
    int qp_type_stats_fd;
    int perf_stats_fd;
    int filter_config_fd;
} ebpf_maps_fds_t;


int ebpf_enhanced_monitor_init(void);


void ebpf_enhanced_monitor_cleanup(void);


int ebpf_set_tenant_id(int pid, uint32_t tenant_id);


int ebpf_get_tenant_id(int pid, uint32_t *tenant_id);


int ebpf_get_tenant_resources(uint32_t tenant_id, tenant_resource_t *resources);


int ebpf_get_perf_stats(perf_stats_t *stats);


int ebpf_get_qp_type_stats(enum qp_type type, uint64_t *count);


int ebpf_set_filter_config(bool enable_filter, bool track_perf);


int ebpf_get_all_tenant_resources(tenant_resource_t *resources, int max_count);


int ebpf_get_enhanced_process_resources(int pid, enhanced_resource_usage_t *usage);


int ebpf_get_enhanced_global_resources(enhanced_resource_usage_t *usage);

#endif // EBPF_ENHANCED_MONITOR_H
