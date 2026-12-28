#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <stdint.h>
#include "shm/shared_memory.h"


static int get_process_resources_via_shared_memory(int pid, resource_usage_t *usage)
{
    if (!usage) {
        return -1;
    }

    int result = shm_get_process_resources(pid, usage);
    if (result == 0) {
        fprintf(stderr, "[EBPF_MONITOR_SHM] Read process usage from shm: PID=%d, QP=%d, MR=%d, Memory=%llu\n",
                pid, usage->qp_count, usage->mr_count, (unsigned long long)usage->memory_used);
    } else {

        memset(usage, 0, sizeof(resource_usage_t));
        fprintf(stderr, "[EBPF_MONITOR_SHM] Failed to read process usage from shm: PID=%d\n", pid);
    }

    return result;
}


static int get_global_resources_via_shared_memory(resource_usage_t *usage)
{
    if (!usage) {
        return -1;
    }

    int result = shm_get_global_resources(usage);
    if (result == 0) {
        fprintf(stderr, "[EBPF_MONITOR_SHM] Read global usage from shm: QP=%d, MR=%d, Memory=%llu\n",
                usage->qp_count, usage->mr_count, (unsigned long long)usage->memory_used);
    } else {

        memset(usage, 0, sizeof(resource_usage_t));
        fprintf(stderr, "[EBPF_MONITOR_SHM] Failed to read global usage from shm\n");
    }

    return result;
}


int ebpf_monitor_init(void)
{
    fprintf(stderr, "[EBPF_MONITOR_SHM] Initializing shared-memory monitor\n");


    if (shm_init() != 0) {
        fprintf(stderr, "[EBPF_MONITOR_SHM] Failed to initialize shared memory\n");
        return -1;
    }

    fprintf(stderr, "[EBPF_MONITOR_SHM] Shared-memory monitor initialized\n");
    return 0;
}


void ebpf_monitor_cleanup(void)
{
    fprintf(stderr, "[EBPF_MONITOR_SHM] Cleaning up shared-memory monitor\n");

}


int ebpf_get_process_resources(int pid, resource_usage_t *usage)
{
    return get_process_resources_via_shared_memory(pid, usage);
}


int ebpf_get_global_resources(resource_usage_t *usage)
{
    return get_global_resources_via_shared_memory(usage);
}


int ebpf_update_process_resources(int pid, const resource_usage_t *usage)
{
    if (!usage) {
        return -1;
    }

    int result = shm_update_process_resources(pid, usage);
    if (result == 0) {
        fprintf(stderr, "[EBPF_MONITOR_SHM] Updated process usage: PID=%d, QP=%d, MR=%d, Memory=%llu\n",
                pid, usage->qp_count, usage->mr_count, (unsigned long long)usage->memory_used);
    } else {
        fprintf(stderr, "[EBPF_MONITOR_SHM] Failed to update process usage: PID=%d\n", pid);
    }

    return result;
}


int ebpf_update_global_resources(const resource_usage_t *usage)
{
    if (!usage) {
        return -1;
    }

    int result = shm_update_global_resources(usage);
    if (result == 0) {
        fprintf(stderr, "[EBPF_MONITOR_SHM] Updated global usage: QP=%d, MR=%d, Memory=%llu\n",
                usage->qp_count, usage->mr_count, (unsigned long long)usage->memory_used);
    } else {
        fprintf(stderr, "[EBPF_MONITOR_SHM] Failed to update global usage\n");
    }

    return result;
}
