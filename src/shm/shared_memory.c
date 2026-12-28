#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <stdint.h>
#include <stdbool.h>
#include <sched.h>
#include <pthread.h>
#include "shared_memory.h"

static int shm_fd = -1;
static shared_memory_data_t* shm_data_ptr = NULL;
static pthread_mutex_t g_local_slot_mutex = PTHREAD_MUTEX_INITIALIZER;

static const char *shared_shm_name(void) {
    const char *name = getenv("MTRDMA_LEGACY_SHM");
    return name && name[0] == '/' ? name : SHM_NAME;
}

static uint64_t get_current_time_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

static void robust_lock(pthread_mutex_t *m, int *recovered) {
    int rc = pthread_mutex_lock(m);
    if (rc == EOWNERDEAD) {
        if (pthread_mutex_consistent(m) != 0) abort();
        if (recovered) *recovered = 1;
    } else if (rc != 0) {
        abort();
    }
}

static void robust_unlock(pthread_mutex_t *m) {
    if (pthread_mutex_unlock(m) != 0) abort();
}

static void usage_zero(resource_usage_t *u) {
    memset(u, 0, sizeof(*u));
}

static void usage_load(const resource_usage_t *u, resource_usage_t *out) {
    out->qp_count = __atomic_load_n(&u->qp_count, __ATOMIC_RELAXED);
    out->mr_count = __atomic_load_n(&u->mr_count, __ATOMIC_RELAXED);
    out->memory_used = __atomic_load_n(&u->memory_used, __ATOMIC_RELAXED);
    out->mr_inflight_count = __atomic_load_n(&u->mr_inflight_count, __ATOMIC_RELAXED);
    out->mr_inflight_bytes = __atomic_load_n(&u->mr_inflight_bytes, __ATOMIC_RELAXED);
    out->qp_inflight_count = __atomic_load_n(&u->qp_inflight_count, __ATOMIC_RELAXED);
    out->cq_inflight_count = __atomic_load_n(&u->cq_inflight_count, __ATOMIC_RELAXED);
    out->pd_inflight_count = __atomic_load_n(&u->pd_inflight_count, __ATOMIC_RELAXED);
    out->qp_destroy_inflight = __atomic_load_n(&u->qp_destroy_inflight, __ATOMIC_RELAXED);
    out->mr_destroy_inflight = __atomic_load_n(&u->mr_destroy_inflight, __ATOMIC_RELAXED);
    out->cq_destroy_inflight = __atomic_load_n(&u->cq_destroy_inflight, __ATOMIC_RELAXED);
    out->pd_destroy_inflight = __atomic_load_n(&u->pd_destroy_inflight, __ATOMIC_RELAXED);
    out->mr_destroy_inflight_bytes = __atomic_load_n(&u->mr_destroy_inflight_bytes, __ATOMIC_RELAXED);
}

static void usage_store(resource_usage_t *u, const resource_usage_t *in) {
    __atomic_store_n(&u->qp_count, in->qp_count, __ATOMIC_RELAXED);
    __atomic_store_n(&u->mr_count, in->mr_count, __ATOMIC_RELAXED);
    __atomic_store_n(&u->memory_used, in->memory_used, __ATOMIC_RELAXED);
    __atomic_store_n(&u->mr_inflight_count, in->mr_inflight_count, __ATOMIC_RELAXED);
    __atomic_store_n(&u->mr_inflight_bytes, in->mr_inflight_bytes, __ATOMIC_RELAXED);
    __atomic_store_n(&u->qp_inflight_count, in->qp_inflight_count, __ATOMIC_RELAXED);
    __atomic_store_n(&u->cq_inflight_count, in->cq_inflight_count, __ATOMIC_RELAXED);
    __atomic_store_n(&u->pd_inflight_count, in->pd_inflight_count, __ATOMIC_RELAXED);
    __atomic_store_n(&u->qp_destroy_inflight, in->qp_destroy_inflight, __ATOMIC_RELAXED);
    __atomic_store_n(&u->mr_destroy_inflight, in->mr_destroy_inflight, __ATOMIC_RELAXED);
    __atomic_store_n(&u->cq_destroy_inflight, in->cq_destroy_inflight, __ATOMIC_RELAXED);
    __atomic_store_n(&u->pd_destroy_inflight, in->pd_destroy_inflight, __ATOMIC_RELAXED);
    __atomic_store_n(&u->mr_destroy_inflight_bytes, in->mr_destroy_inflight_bytes, __ATOMIC_RELAXED);
}

static void init_robust_mutex(pthread_mutex_t *m, pthread_mutexattr_t *attr) {
    if (pthread_mutex_init(m, attr) != 0) abort();
}

static void init_layout(shared_memory_data_t *data) {
    memset(data, 0, sizeof(*data));
    data->magic = SHM_LAYOUT_MAGIC;
    data->layout_version = SHM_LAYOUT_VERSION;

    pthread_mutexattr_t attr;
    if (pthread_mutexattr_init(&attr) ||
        pthread_mutexattr_setpshared(&attr, PTHREAD_PROCESS_SHARED) ||
        pthread_mutexattr_setrobust(&attr, PTHREAD_MUTEX_ROBUST)) abort();
    init_robust_mutex(&data->global_writer_lock, &attr);
    for (int i = 0; i < MAX_PROCESSES; i++) {
        __atomic_store_n(&data->process_slots[i].state, 0, __ATOMIC_RELAXED);
        __atomic_store_n(&data->process_slots[i].pid, 0, __ATOMIC_RELAXED);
        __atomic_store_n(&data->process_slots[i].start_time, 0, __ATOMIC_RELAXED);
        __atomic_store_n(&data->process_slots[i].seq, 0, __ATOMIC_RELAXED);
        usage_zero(&data->process_slots[i].usage);
        init_robust_mutex(&data->process_slots[i].writer_lock, &attr);
    }
    pthread_mutexattr_destroy(&attr);

    for (int i = 0; i < 2; i++) {
        usage_zero(&data->global_buf[i].stats);
        data->global_buf[i].max_global_qp = 1000;
        data->global_buf[i].max_global_mr = 1000;
        data->global_buf[i].max_global_memory = 1024UL * 1024UL * 1024UL;
        data->global_buf[i].generation = 1;
    }
    __atomic_store_n(&data->global_publish, (1ULL << 1) | 0ULL, __ATOMIC_RELEASE);
    data->last_update_time = get_current_time_ns();
}

int shm_init(void) {
    if (getenv("MTRDMA_GC_DIAG"))
        fprintf(stderr, "[SHM] using process accounting object %s\n", shared_shm_name());
    shm_fd = shm_open(shared_shm_name(), O_CREAT | O_RDWR, 0666);
    if (shm_fd == -1) {
        perror("[SHM] shm_open failed");
        return -1;
    }
    if (geteuid() == 0 &&
        (fchown(shm_fd, 0, 0) < 0 || fchmod(shm_fd, 0666) < 0)) {
        perror("[SHM] set root-owned writable accounting permissions failed");
        close(shm_fd);
        shm_fd = -1;
        return -1;
    }
    if (flock(shm_fd, LOCK_EX) == -1) {
        perror("[SHM] flock failed");
        close(shm_fd);
        shm_fd = -1;
        return -1;
    }
    if (ftruncate(shm_fd, sizeof(shared_memory_data_t)) == -1) {
        perror("[SHM] ftruncate failed");
        flock(shm_fd, LOCK_UN);
        close(shm_fd);
        shm_fd = -1;
        return -1;
    }
    shm_data_ptr = (shared_memory_data_t*)mmap(NULL, sizeof(shared_memory_data_t),
                                              PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    if (shm_data_ptr == MAP_FAILED) {
        perror("[SHM] mmap failed");
        flock(shm_fd, LOCK_UN);
        close(shm_fd);
        shm_fd = -1;
        shm_data_ptr = NULL;
        return -1;
    }
    if (shm_data_ptr->magic != SHM_LAYOUT_MAGIC ||
        shm_data_ptr->layout_version != SHM_LAYOUT_VERSION) {
        init_layout(shm_data_ptr);
        fprintf(stderr, "[SHM] initialized new v%u layout\n", SHM_LAYOUT_VERSION);
    }
    flock(shm_fd, LOCK_UN);
    fprintf(stderr, "[SHM] Shared memory initialized successfully\n");
    return 0;
}

int shm_destroy(void) {
    if (shm_data_ptr != NULL) {
        munmap(shm_data_ptr, sizeof(shared_memory_data_t));
        shm_data_ptr = NULL;
    }
    if (shm_fd != -1) {
        close(shm_fd);
        shm_fd = -1;
    }
    if (shm_unlink(shared_shm_name()) == -1) {
        perror("[SHM] shm_unlink failed");
        return -1;
    }
    fprintf(stderr, "[SHM] Shared memory destroyed successfully\n");
    return 0;
}

shared_memory_data_t* shm_get_ptr(void) {
    return shm_data_ptr;
}

/* Compatibility stubs only.  There is no cross-tenant lock any more. */
void shm_lock(shared_memory_data_t* data) { (void)data; }
void shm_unlock(shared_memory_data_t* data) { (void)data; }

static int global_snapshot(global_state_t *out) {
    if (!shm_data_ptr) return -1;
    for (int attempt = 0; attempt < 64; attempt++) {
        uint64_t t1 = __atomic_load_n(&shm_data_ptr->global_publish, __ATOMIC_ACQUIRE);
        unsigned idx = (unsigned)(t1 & 1ULL);
        global_state_t tmp = shm_data_ptr->global_buf[idx];
        uint64_t t2 = __atomic_load_n(&shm_data_ptr->global_publish, __ATOMIC_ACQUIRE);
        if (t1 == t2) {
            *out = tmp;
            return 0;
        }
    }
    return -1;
}

static int global_publish_update(const resource_usage_t *stats, int set_stats,
                                 int set_limits, uint32_t max_qp, uint32_t max_mr,
                                 uint64_t max_memory) {
    if (!shm_data_ptr) return -1;
    int recovered = 0;
    robust_lock(&shm_data_ptr->global_writer_lock, &recovered);
    uint64_t old = __atomic_load_n(&shm_data_ptr->global_publish, __ATOMIC_ACQUIRE);
    unsigned old_idx = (unsigned)(old & 1ULL);
    unsigned new_idx = old_idx ^ 1U;
    uint64_t gen = (old >> 1) + 1ULL;
    shm_data_ptr->global_buf[new_idx] = shm_data_ptr->global_buf[old_idx];
    if (set_stats) shm_data_ptr->global_buf[new_idx].stats = *stats;
    if (set_limits) {
        shm_data_ptr->global_buf[new_idx].max_global_qp = max_qp;
        shm_data_ptr->global_buf[new_idx].max_global_mr = max_mr;
        shm_data_ptr->global_buf[new_idx].max_global_memory = max_memory;
    }
    shm_data_ptr->global_buf[new_idx].generation = gen;
    __atomic_store_n(&shm_data_ptr->global_publish, (gen << 1) | new_idx, __ATOMIC_RELEASE);
    __atomic_store_n(&shm_data_ptr->last_update_time, get_current_time_ns(), __ATOMIC_RELAXED);
    robust_unlock(&shm_data_ptr->global_writer_lock);
    return 0;
}

int shm_get_global_resources(resource_usage_t* usage) {
    if (!usage || !shm_data_ptr) return -1;
    global_state_t snap;
    if (global_snapshot(&snap) != 0) return -1;
    *usage = snap.stats;
    return 0;
}

int shm_update_global_resources(const resource_usage_t* usage) {
    if (!usage || !shm_data_ptr) return -1;
    return global_publish_update(usage, 1, 0, 0, 0, 0);
}

int shm_set_global_limits(uint32_t max_qp, uint32_t max_mr, uint64_t max_memory) {
    if (!shm_data_ptr) return -1;
    return global_publish_update(NULL, 0, 1, max_qp, max_mr, max_memory);
}

static process_snapshot_slot_t *slot_find_live(pid_t pid, uint64_t start_time) {
    if (!shm_data_ptr) return NULL;
    for (int i = 0; i < MAX_PROCESSES; i++) {
        process_snapshot_slot_t *slot = &shm_data_ptr->process_slots[i];
        if (__atomic_load_n(&slot->state, __ATOMIC_ACQUIRE) != 2U) continue;
        if (__atomic_load_n(&slot->pid, __ATOMIC_ACQUIRE) != pid) continue;
        if (__atomic_load_n(&slot->start_time, __ATOMIC_ACQUIRE) != start_time) continue;
        return slot;
    }
    return NULL;
}

static process_snapshot_slot_t *slot_claim(pid_t pid, uint64_t start_time) {
    if (!shm_data_ptr) return NULL;
    for (int i = 0; i < MAX_PROCESSES; i++) {
        process_snapshot_slot_t *slot = &shm_data_ptr->process_slots[i];
        uint32_t expected = 0U;
        if (!__atomic_compare_exchange_n(&slot->state, &expected, 1U, 0,
                                         __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            continue;
        __atomic_store_n(&slot->pid, pid, __ATOMIC_RELAXED);
        __atomic_store_n(&slot->start_time, start_time, __ATOMIC_RELAXED);
        __atomic_store_n(&slot->seq, 0U, __ATOMIC_RELAXED);
        usage_zero(&slot->usage);
        __atomic_store_n(&slot->state, 2U, __ATOMIC_RELEASE);
        return slot;
    }
    return NULL;
}

static int slot_read_copy(process_snapshot_slot_t *slot, resource_usage_t *out) {
    for (int attempt = 0; attempt < 128; attempt++) {
        uint32_t s1 = __atomic_load_n(&slot->seq, __ATOMIC_ACQUIRE);
        if (s1 & 1U) {
            sched_yield();
            continue;
        }
        resource_usage_t tmp;
        usage_load(&slot->usage, &tmp);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        uint32_t s2 = __atomic_load_n(&slot->seq, __ATOMIC_ACQUIRE);
        if (s1 == s2 && !(s2 & 1U)) {
            *out = tmp;
            return 0;
        }
    }
    return -1;
}

static int slot_write_locked(process_snapshot_slot_t *slot, int *recovered,
                             const resource_usage_t *usage) {
    robust_lock(&slot->writer_lock, recovered);
    uint32_t seq = __atomic_load_n(&slot->seq, __ATOMIC_RELAXED);
    if (recovered && *recovered) seq &= ~1U;
    if (seq & 1U) seq &= ~1U;
    __atomic_store_n(&slot->seq, seq + 1U, __ATOMIC_RELEASE);
    usage_store(&slot->usage, usage);
    __atomic_store_n(&slot->seq, seq + 2U, __ATOMIC_RELEASE);
    robust_unlock(&slot->writer_lock);
    return 0;
}

int shm_get_process_resources(pid_t pid, resource_usage_t* usage) {
    if (!usage || !shm_data_ptr || pid <= 0) return -1;
    pthread_mutex_lock(&g_local_slot_mutex);
    process_snapshot_slot_t *slot = NULL;
    for (int i = 0; i < MAX_PROCESSES; i++) {
        process_snapshot_slot_t *s = &shm_data_ptr->process_slots[i];
        if (__atomic_load_n(&s->state, __ATOMIC_ACQUIRE) == 2U &&
            __atomic_load_n(&s->pid, __ATOMIC_ACQUIRE) == pid) {
            slot = s;
            break;
        }
    }
    if (!slot) {
        pthread_mutex_unlock(&g_local_slot_mutex);
        memset(usage, 0, sizeof(*usage));
        return 0;
    }
    int rc = slot_read_copy(slot, usage);
    pthread_mutex_unlock(&g_local_slot_mutex);
    return rc;
}

int shm_update_process_resources(pid_t pid, const resource_usage_t* usage) {
    uint64_t start_time = 0;
    if (!usage || pid <= 0) return -1;
    char path[64], line[4096], *right_paren, *save, *token;
    FILE *fp;
    snprintf(path, sizeof(path), "/proc/%ld/stat", (long)pid);
    fp = fopen(path, "r");
    if (!fp || !fgets(line, sizeof(line), fp)) {
        if (fp) fclose(fp);
        return -1;
    }
    fclose(fp);
    right_paren = strrchr(line, ')');
    if (!right_paren) return -1;
    token = strtok_r(right_paren + 2, " ", &save);
    for (int field = 3; token; field++, token = strtok_r(NULL, " ", &save)) {
        if (field == 22) {
            char *end;
            unsigned long long value = strtoull(token, &end, 10);
            if (end == token) return -1;
            start_time = (uint64_t)value;
            break;
        }
    }
    if (!start_time) return -1;
    return shm_update_process_resources_identity(pid, start_time, usage);
}

int shm_update_process_resources_identity(pid_t pid, uint64_t start_time,
                                          const resource_usage_t* usage) {
    if (!usage || !shm_data_ptr || pid <= 0) return -1;
    pthread_mutex_lock(&g_local_slot_mutex);
    process_snapshot_slot_t *slot = slot_find_live(pid, start_time);
    if (!slot) {
        slot = slot_claim(pid, start_time);
        if (!slot) {
            pthread_mutex_unlock(&g_local_slot_mutex);
            return -1;
        }
    }
    int recovered = 0;
    slot_write_locked(slot, &recovered, usage);
    __atomic_store_n(&shm_data_ptr->last_update_time, get_current_time_ns(), __ATOMIC_RELAXED);
    pthread_mutex_unlock(&g_local_slot_mutex);
    return 0;
}

int shm_get_process_resources_identity(pid_t pid, uint64_t start_time,
                                       resource_usage_t* usage) {
    if (!usage || !shm_data_ptr || pid <= 0) return -1;
    process_snapshot_slot_t *slot = slot_find_live(pid, start_time);
    if (!slot) return -1;
    int rc = slot_read_copy(slot, usage);
    if (rc == 0 &&
        (__atomic_load_n(&slot->state, __ATOMIC_ACQUIRE) != 2U ||
         __atomic_load_n(&slot->pid, __ATOMIC_ACQUIRE) != pid ||
         __atomic_load_n(&slot->start_time, __ATOMIC_ACQUIRE) != start_time))
        rc = -1;
    return rc;
}

int shm_clear_process_resources_identity(pid_t pid, uint64_t start_time,
                                         resource_usage_t* usage) {
    if (!shm_data_ptr || pid <= 0) return -1;
    process_snapshot_slot_t *slot = slot_find_live(pid, start_time);
    if (!slot) return -1;
    int recovered = 0;
    robust_lock(&slot->writer_lock, &recovered);
    if (__atomic_load_n(&slot->pid, __ATOMIC_ACQUIRE) != pid ||
        __atomic_load_n(&slot->start_time, __ATOMIC_ACQUIRE) != start_time) {
        robust_unlock(&slot->writer_lock);
        return -1;
    }
    resource_usage_t tmp;
    usage_load(&slot->usage, &tmp);
    if (usage) *usage = tmp;
    uint32_t seq = __atomic_load_n(&slot->seq, __ATOMIC_RELAXED);
    if (seq & 1U) seq &= ~1U;
    __atomic_store_n(&slot->seq, seq + 1U, __ATOMIC_RELEASE);
    resource_usage_t zero;
    usage_zero(&zero);
    usage_store(&slot->usage, &zero);
    __atomic_store_n(&slot->pid, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&slot->start_time, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&slot->seq, seq + 2U, __ATOMIC_RELEASE);
    __atomic_store_n(&slot->state, 0U, __ATOMIC_RELEASE);
    __atomic_store_n(&shm_data_ptr->last_update_time, get_current_time_ns(), __ATOMIC_RELAXED);
    robust_unlock(&slot->writer_lock);
    return 0;
}
