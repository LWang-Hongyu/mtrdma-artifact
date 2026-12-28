#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <stdint.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "ebpf_enhanced_monitor.h"
#include "shm/shared_memory.h"


#define EBPF_PROG_PATH "/sys/fs/bpf/rdma_monitor_enhanced"
#define EBPF_OBJ_FILE "rdma_monitor_enhanced.bpf.o"


static struct bpf_object *obj = NULL;
static struct bpf_link *links[16] = {NULL};
static int link_count = 0;
static ebpf_maps_fds_t map_fds = {-1, -1, -1, -1, -1, -1, -1};


static int find_map_fd(const char *name) {
    if (!obj) return -1;

    struct bpf_map *map = bpf_object__find_map_by_name(obj, name);
    if (!map) {
        fprintf(stderr, "[EBPF_ENHANCED] Cannot find map: %s\n", name);
        return -1;
    }

    return bpf_map__fd(map);
}


int ebpf_enhanced_monitor_init(void) {
    fprintf(stderr, "[EBPF_ENHANCED] Initializing enhanced eBPF monitor\n");


    if (shm_init() != 0) {
        fprintf(stderr, "[EBPF_ENHANCED] Failed to initialize shared memory\n");
        return -1;
    }

    char obj_path[256];
    const char *ebpf_dir = getenv("MTRDMA_EBPF_DIR"); snprintf(obj_path, sizeof(obj_path), "%s/%s", ebpf_dir ? ebpf_dir : ".", EBPF_OBJ_FILE);


    if (access(obj_path, F_OK) != 0) {
        fprintf(stderr, "[EBPF_ENHANCED] eBPF object not found: %s\n", obj_path);
        fprintf(stderr, "[EBPF_ENHANCED] Running in shared-memory mode\n");

        return 0;
    }


    struct bpf_object_open_opts opts = {};
    opts.sz = sizeof(opts);

    obj = bpf_object__open_file(obj_path, &opts);
    if (!obj) {
        fprintf(stderr, "[EBPF_ENHANCED] Cannot open eBPF object: %s\n", obj_path);
        fprintf(stderr, "[EBPF_ENHANCED] Running in shared-memory mode\n");
        return 0;
    }


    int err = bpf_object__load(obj);
    if (err) {
        fprintf(stderr, "[EBPF_ENHANCED] Failed to load eBPF program: %d\n", err);
        bpf_object__close(obj);
        obj = NULL;
        return 0;
    }


    map_fds.process_resources_fd = find_map_fd("process_resources");
    map_fds.global_resources_fd = find_map_fd("global_resources");
    map_fds.tenant_resources_fd = find_map_fd("tenant_resources");
    map_fds.pid_to_tenant_fd = find_map_fd("pid_to_tenant");
    map_fds.qp_type_stats_fd = find_map_fd("qp_type_stats");
    map_fds.perf_stats_fd = find_map_fd("perf_stats");
    map_fds.filter_config_fd = find_map_fd("filter_config");


    struct bpf_program *prog;
    bpf_object__for_each_program(prog, obj) {
        const char *prog_name = bpf_program__name(prog);


        if (strstr(prog_name, "kprobe_") || strstr(prog_name, "kretprobe_")) {
            struct bpf_link *link = bpf_program__attach(prog);
            if (!link) {
                fprintf(stderr, "[EBPF_ENHANCED] Failed to attach program: %s\n", prog_name);
            } else {
                links[link_count++] = link;
                fprintf(stderr, "[EBPF_ENHANCED] Attached program: %s\n", prog_name);
            }
        }
    }


    ebpf_set_filter_config(true, true);

    fprintf(stderr, "[EBPF_ENHANCED] Enhanced eBPF monitor initialized\n");
    fprintf(stderr, "[EBPF_ENHANCED] Attached %d eBPF programs\n", link_count);

    return 0;
}


void ebpf_enhanced_monitor_cleanup(void) {
    fprintf(stderr, "[EBPF_ENHANCED] Cleaning up enhanced eBPF monitor\n");


    for (int i = 0; i < link_count; i++) {
        if (links[i]) {
            bpf_link__destroy(links[i]);
            links[i] = NULL;
        }
    }
    link_count = 0;


    if (obj) {
        bpf_object__close(obj);
        obj = NULL;
    }


    memset(&map_fds, -1, sizeof(map_fds));
}


int ebpf_set_tenant_id(int pid, uint32_t tenant_id) {
    if (map_fds.pid_to_tenant_fd < 0) {

        fprintf(stderr, "[EBPF_ENHANCED] eBPF map unavailable; using shared memory for PID=%d -> Tenant=%u\n",
                pid, tenant_id);

        return 0;
    }

    uint32_t key = pid;
    int err = bpf_map_update_elem(map_fds.pid_to_tenant_fd, &key, &tenant_id, BPF_ANY);
    if (err) {
        fprintf(stderr, "[EBPF_ENHANCED] Failed to set tenant ID: %d\n", err);
        return -1;
    }

    fprintf(stderr, "[EBPF_ENHANCED] Set tenant mapping PID=%d -> Tenant=%u\n", pid, tenant_id);
    return 0;
}


int ebpf_get_tenant_id(int pid, uint32_t *tenant_id) {
    if (!tenant_id) return -1;

    if (map_fds.pid_to_tenant_fd < 0) {
        *tenant_id = 0;
        return 0;
    }

    uint32_t key = pid;
    int err = bpf_map_lookup_elem(map_fds.pid_to_tenant_fd, &key, tenant_id);
    if (err) {
        *tenant_id = 0;
    }

    return 0;
}


int ebpf_get_tenant_resources(uint32_t tenant_id, tenant_resource_t *resources) {
    if (!resources) return -1;

    if (map_fds.tenant_resources_fd < 0) {

        memset(resources, 0, sizeof(tenant_resource_t));
        resources->tenant_id = tenant_id;
        return 0;
    }

    int err = bpf_map_lookup_elem(map_fds.tenant_resources_fd, &tenant_id, resources);
    if (err) {
        memset(resources, 0, sizeof(tenant_resource_t));
        resources->tenant_id = tenant_id;
    }

    return 0;
}


int ebpf_get_perf_stats(perf_stats_t *stats) {
    if (!stats) return -1;

    if (map_fds.perf_stats_fd < 0) {
        memset(stats, 0, sizeof(perf_stats_t));
        return 0;
    }

    uint32_t key = 0;
    int err = bpf_map_lookup_elem(map_fds.perf_stats_fd, &key, stats);
    if (err) {
        memset(stats, 0, sizeof(perf_stats_t));
    }

    return 0;
}


int ebpf_get_qp_type_stats(enum qp_type type, uint64_t *count) {
    if (!count || type < 0 || type >= MAX_QP_TYPES) return -1;

    if (map_fds.qp_type_stats_fd < 0) {
        *count = 0;
        return 0;
    }

    uint32_t key = type;
    int err = bpf_map_lookup_elem(map_fds.qp_type_stats_fd, &key, count);
    if (err) {
        *count = 0;
    }

    return 0;
}


int ebpf_set_filter_config(bool enable_filter, bool track_perf) {
    if (map_fds.filter_config_fd < 0) {
        return 0;
    }

    uint32_t key = 0;
    uint32_t config = 0;
    if (enable_filter) config |= 0x1;
    if (track_perf) config |= 0x2;

    int err = bpf_map_update_elem(map_fds.filter_config_fd, &key, &config, BPF_ANY);
    if (err) {
        fprintf(stderr, "[EBPF_ENHANCED] Failed to set filter config: %d\n", err);
        return -1;
    }

    fprintf(stderr, "[EBPF_ENHANCED] Filter config set: enable_filter=%d, track_perf=%d\n",
            enable_filter, track_perf);
    return 0;
}


int ebpf_get_all_tenant_resources(tenant_resource_t *resources, int max_count) {
    if (!resources || max_count <= 0) return -1;

    if (map_fds.tenant_resources_fd < 0) {
        return 0;
    }

    int count = 0;
    uint32_t key, prev_key = 0;

    while (count < max_count && bpf_map_get_next_key(map_fds.tenant_resources_fd,
                                                      prev_key == 0 ? NULL : &prev_key,
                                                      &key) == 0) {
        tenant_resource_t *res = &resources[count];
        if (bpf_map_lookup_elem(map_fds.tenant_resources_fd, &key, res) == 0) {
            count++;
        }
        prev_key = key;
    }

    return count;
}


int ebpf_get_enhanced_process_resources(int pid, enhanced_resource_usage_t *usage) {
    if (!usage) return -1;

    if (map_fds.process_resources_fd < 0) {

        resource_usage_t basic_usage;
        int ret = shm_get_process_resources(pid, &basic_usage);
        if (ret == 0) {
            memset(usage, 0, sizeof(enhanced_resource_usage_t));
            usage->qp_count = basic_usage.qp_count;
            usage->mr_count = basic_usage.mr_count;
            usage->memory_used = basic_usage.memory_used;
        }
        return ret;
    }

    uint32_t key = pid;
    int err = bpf_map_lookup_elem(map_fds.process_resources_fd, &key, usage);
    if (err) {
        memset(usage, 0, sizeof(enhanced_resource_usage_t));
    }

    return 0;
}


int ebpf_get_enhanced_global_resources(enhanced_resource_usage_t *usage) {
    if (!usage) return -1;

    if (map_fds.global_resources_fd < 0) {

        resource_usage_t basic_usage;
        int ret = shm_get_global_resources(&basic_usage);
        if (ret == 0) {
            memset(usage, 0, sizeof(enhanced_resource_usage_t));
            usage->qp_count = basic_usage.qp_count;
            usage->mr_count = basic_usage.mr_count;
            usage->memory_used = basic_usage.memory_used;
        }
        return ret;
    }

    uint32_t key = 0;
    int err = bpf_map_lookup_elem(map_fds.global_resources_fd, &key, usage);
    if (err) {
        memset(usage, 0, sizeof(enhanced_resource_usage_t));
    }

    return 0;
}
