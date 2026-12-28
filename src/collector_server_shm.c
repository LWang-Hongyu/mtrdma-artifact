

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <pthread.h>
#include <errno.h>
#include <stdint.h>
#include <sys/types.h>
#include <linux/bpf.h>
#include <sys/syscall.h>
#include <time.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "shm/shared_memory.h"
#include "shm/shared_memory_tenant.h"
#include "ebpf/ebpf_monitor_shm.h"


static volatile int running = 1;
static uint32_t max_global_qp = 10;
static pthread_mutex_t qp_count_mutex = PTHREAD_MUTEX_INITIALIZER;


static uint64_t max_global_memory = 1024ULL * 1024ULL * 1024ULL * 10;
static pthread_mutex_t memory_count_mutex = PTHREAD_MUTEX_INITIALIZER;


static int process_resources_map_fd = -1;
static int global_resources_map_fd = -1;
static pthread_t sync_thread;
static pthread_mutex_t ebpf_sync_mutex = PTHREAD_MUTEX_INITIALIZER;


static void update_max_global_qp(void) {

    const char *max_qp_str = getenv("RDMA_INTERCEPT_MAX_GLOBAL_QP");
    if (max_qp_str) {
        uint32_t new_max = atoi(max_qp_str);
        if (new_max > 0) {
            pthread_mutex_lock(&qp_count_mutex);
            max_global_qp = new_max;
            pthread_mutex_unlock(&qp_count_mutex);
            printf("Updated global QP limit: %u\n", new_max);
        }
    }
}


static void update_max_global_memory(void) {

    const char *max_memory_str = getenv("RDMA_INTERCEPT_MAX_GLOBAL_MEMORY");
    if (max_memory_str) {
        uint64_t new_max = atoll(max_memory_str);
        if (new_max > 0) {
            pthread_mutex_lock(&memory_count_mutex);
            max_global_memory = new_max;
            pthread_mutex_unlock(&memory_count_mutex);
            printf("Updated global memory limit: %llu bytes\n", (unsigned long long)new_max);
        }
    }
}


static void signal_handler(int sig __attribute__((unused)))
{
    running = 0;
    printf("\nSignal received, exiting...\n");
}


static void sync_ebpf_data_to_shared_memory(void)
{
    pthread_mutex_lock(&ebpf_sync_mutex);

    shared_memory_data_t* shm_data = shm_get_ptr();
    if (!shm_data) {
        pthread_mutex_unlock(&ebpf_sync_mutex);
        return;
    }


    if (global_resources_map_fd >= 0) {
        uint32_t key = 0;
        resource_usage_t global_usage = {};

        int lookup_err = bpf_map_lookup_elem(global_resources_map_fd, &key, &global_usage);
        if (lookup_err == 0) {
            printf("[COLLECTOR] Global resources from eBPF map: QP=%d, MR=%d, Memory=%llu\n",
                   global_usage.qp_count, global_usage.mr_count, (unsigned long long)global_usage.memory_used);
            // Tenant accounting is authoritative for the global admission
            // snapshot when active tenants exist; the eBPF aggregate has a
            // different object/coverage scope and must not overwrite it.
            tenant_info_t active_tenants[MAX_TENANTS];
            int active_count = tenant_get_active_list(active_tenants, MAX_TENANTS);
            if (active_count > 0) {
                if (tenant_rebuild_global_usage_snapshot() != 0)
                    fprintf(stderr, "[COLLECTOR] tenant global snapshot rebuild failed\n");
            } else {
                if (shm_update_global_resources(&global_usage) != 0)
                    fprintf(stderr, "[COLLECTOR] global snapshot update failed\n");
            }
            resource_usage_t snapshot = {0};
            if (shm_get_global_resources(&snapshot) == 0)
                printf("[COLLECTOR] global snapshot sync complete: QP=%d, MR=%d, Memory=%llu\n",
                       snapshot.qp_count, snapshot.mr_count,
                       (unsigned long long)snapshot.memory_used);
        } else {
            printf("[COLLECTOR] Failed to read global resources from eBPF map: %d\n", lookup_err);
        }
    }


    if (process_resources_map_fd >= 0) {

        uint32_t current_pid = 0;
        uint32_t next_pid = 0;
        resource_usage_t usage = {};


        while (bpf_map_get_next_key(process_resources_map_fd, &current_pid, &next_pid) == 0) {
            if (bpf_map_lookup_elem(process_resources_map_fd, &next_pid, &usage) == 0) {

                shm_update_process_resources(next_pid, &usage);
            }
            current_pid = next_pid;
        }
    }

    pthread_mutex_unlock(&ebpf_sync_mutex);
}


static void *sync_thread_func(void *arg __attribute__((unused)))
{

    struct timespec interval = {.tv_sec = 0, .tv_nsec = 100000000};

    while (running) {
        sync_ebpf_data_to_shared_memory();
        nanosleep(&interval, NULL);
    }

    return NULL;
}


static int initialize_service(void)
{

    if (shm_init() != 0) {
        fprintf(stderr, "Failed to initialize shared memory\n");
        return -1;
    }
    if (tenant_shm_init() != 0) {
        fprintf(stderr, "Failed to initialize tenant shared memory\n");
        return -1;
    }


    update_max_global_qp();


    update_max_global_memory();


    shm_set_global_limits(max_global_qp, 1000, max_global_memory);


    process_resources_map_fd = bpf_obj_get("/sys/fs/bpf/process_resources");
    if (process_resources_map_fd < 0) {
        fprintf(stderr, "Failed to open process-resource eBPF map fd: %d (errno: %s)\n", errno, strerror(errno));
        fprintf(stderr, "Hint: ensure the eBPF program is loaded and maps are pinned in bpffs\n");
    } else {
        printf("Opened process-resource eBPF map fd: %d\n", process_resources_map_fd);
    }

    global_resources_map_fd = bpf_obj_get("/sys/fs/bpf/global_resources");
    if (global_resources_map_fd < 0) {
        fprintf(stderr, "Failed to open global-resource eBPF map fd: %d (errno: %s)\n", errno, strerror(errno));
        fprintf(stderr, "Hint: ensure the eBPF program is loaded and maps are pinned in bpffs\n");
    } else {
        printf("Opened global-resource eBPF map fd: %d\n", global_resources_map_fd);
    }


    int ret = pthread_create(&sync_thread, NULL, sync_thread_func, NULL);
    if (ret != 0) {
        fprintf(stderr, "Failed to create sync thread: %d\n", ret);
        return -1;
    }

    printf("Collector service initialized; shared memory is ready\n");
    return 0;
}


static void cleanup_service(void)
{
    running = 0;

    if (sync_thread) {
        pthread_join(sync_thread, NULL);
    }

    if (process_resources_map_fd >= 0) {
        close(process_resources_map_fd);
    }

    if (global_resources_map_fd >= 0) {
        close(global_resources_map_fd);
    }

    printf("Collector service stopped\n");
}


int main(int argc __attribute__((unused)), char *argv[] __attribute__((unused)))
{
    printf("Starting shared-memory collector service...\n");
    printf("Global QP limit from env: %s -> %d\n",
           getenv("RDMA_INTERCEPT_MAX_GLOBAL_QP") ? : "NULL",
           max_global_qp);

    if (getenv("RDMA_INTERCEPT_MAX_GLOBAL_MEMORY")) {
        printf("RDMA_INTERCEPT_MAX_GLOBAL_MEMORY not set\n");
    }


    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);


    if (initialize_service() != 0) {
        fprintf(stderr, "Service initialization failed\n");
        return 1;
    }

    printf("Shared-memory collector service started; syncing eBPF telemetry...\n");
    printf("Press Ctrl+C to exit\n");


    while (running) {
        sleep(1);
    }


    cleanup_service();

    return 0;
}
