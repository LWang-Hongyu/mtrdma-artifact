#ifndef EBPF_MONITOR_SHM_H
#define EBPF_MONITOR_SHM_H

#include <stdint.h>
#include "../shm/shared_memory.h"


int ebpf_monitor_init(void);


void ebpf_monitor_cleanup(void);


int ebpf_get_process_resources(int pid, resource_usage_t *usage);


int ebpf_get_global_resources(resource_usage_t *usage);


int ebpf_update_process_resources(int pid, const resource_usage_t *usage);


int ebpf_update_global_resources(const resource_usage_t *usage);

#endif // EBPF_MONITOR_SHM_H
