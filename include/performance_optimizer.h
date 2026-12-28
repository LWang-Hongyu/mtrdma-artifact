#ifndef PERFORMANCE_OPTIMIZER_H
#define PERFORMANCE_OPTIMIZER_H

#include <stdint.h>
#include <stdbool.h>
#include <time.h>
#include "../src/shm/shared_memory.h"


#define RESOURCE_CACHE_SIZE 1024
#define CACHE_LINE_SIZE 64
#define CACHE_BUCKET_COUNT 256


typedef struct __attribute__((aligned(CACHE_LINE_SIZE))) {
    pid_t pid;
    resource_usage_t usage;
    uint64_t last_update;
    volatile uint32_t valid;
    volatile uint32_t lock;
} cache_entry_t;


typedef struct {
    cache_entry_t entries[CACHE_BUCKET_COUNT];
    uint64_t hit_count;
    uint64_t miss_count;
    uint64_t eviction_count;
    uint32_t ttl_ms;
} resource_cache_t;


typedef struct {
    resource_usage_t pending_updates[CACHE_BUCKET_COUNT];
    pid_t pids[CACHE_BUCKET_COUNT];
    int count;
    uint64_t last_flush;
    uint32_t flush_interval_ms;
} batch_buffer_t;


typedef struct {
    uint64_t total_operations;
    uint64_t intercepted_operations;
    uint64_t allowed_operations;
    uint64_t denied_operations;
    uint64_t total_latency_ns;
    uint64_t min_latency_ns;
    uint64_t max_latency_ns;
    double avg_latency_ns;


    uint64_t cache_hits;
    uint64_t cache_misses;
    double cache_hit_rate;


    uint64_t batch_flushes;
    uint64_t batched_updates;

    time_t start_time;
} perf_optimizer_stats_t;


int perf_optimizer_init(void);


void perf_optimizer_cleanup(void);


bool perf_optimizer_get_cached_resources(pid_t pid, resource_usage_t *usage);


void perf_optimizer_update_cached_resources(pid_t pid, const resource_usage_t *usage);


void perf_optimizer_invalidate_cache(pid_t pid);


void perf_optimizer_clear_cache(void);


int perf_optimizer_batch_update_resource(pid_t pid, const resource_usage_t *usage);


void perf_optimizer_flush_batch_buffer(void);


void perf_optimizer_set_cache_ttl(uint32_t ttl_ms);


void perf_optimizer_set_batch_interval(uint32_t interval_ms);


void perf_optimizer_enable_cache(bool enable);


void perf_optimizer_enable_batching(bool enable);


void perf_optimizer_get_stats(perf_optimizer_stats_t *stats);


void perf_optimizer_reset_stats(void);


void perf_optimizer_print_stats(void);


bool perf_optimizer_check_resource_fast(pid_t pid, int resource_type,
                                         uint32_t current, uint32_t requested,
                                         uint32_t limit);


void perf_optimizer_prefetch_resources(pid_t pid);


void perf_optimizer_adaptive_adjust(void);

#endif // PERFORMANCE_OPTIMIZER_H
