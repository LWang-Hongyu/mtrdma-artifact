#define _GNU_SOURCE
#include "mtrdma_binding.h"
#include "shm/shared_memory_tenant.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#include <pthread.h>

#define MTRDMA_REQUEST_MAGIC 0x4d545251U /* MTRQ */
#define MTRDMA_RESPONSE_MAGIC 0x4d545253U /* MTRS */
#define MTRDMA_MAX_RULES 1024U
#define MTRDMA_IO_TIMEOUT_SEC 2

typedef struct {
    uint32_t magic;
    uint32_t reserved;
    pid_t pid;
    uint64_t start_time;
} mtrdma_register_request_t;

typedef struct {
    uint32_t magic;
    int32_t status;
    uint32_t tenant_id;
    uint32_t slot;
    uint64_t start_time;
} mtrdma_register_response_t;

typedef struct {
    char prefix[MTRDMA_CGROUP_PATH_MAX];
    uint32_t tenant_id;
} mtrdma_prefix_rule_t;

static mtrdma_binding_table_t *g_client_table;
static size_t g_client_table_size;
static int g_server_fd = -1;
static int g_server_shm_fd = -1;
static mtrdma_binding_table_t *g_server_table;
static mtrdma_prefix_rule_t g_rules[MTRDMA_MAX_RULES];
static size_t g_rule_count;
static int g_rules_loaded;
static pthread_mutex_t g_binding_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_register_mutex = PTHREAD_MUTEX_INITIALIZER;

static const char *env_or_default(const char *name, const char *fallback) {
    const char *value = getenv(name);
    return value && value[0] ? value : fallback;
}

int mtrdma_binding_mode_enabled(void) {
    /* Identity binding is mandatory in the deployed library. It is not an
     * environment-controlled feature flag, because tenants control env. */
    return 1;
}

static int read_start_time(pid_t pid, uint64_t *out) {
    char path[64], line[4096], *right_paren, *save, *tok;
    FILE *fp;
    int field;

    if (!out) return -1;
    snprintf(path, sizeof(path), "/proc/%ld/stat", (long)pid);
    fp = fopen(path, "r");
    if (!fp || !fgets(line, sizeof(line), fp)) {
        if (fp) fclose(fp);
        return -1;
    }
    fclose(fp);
    right_paren = strrchr(line, ')');
    if (!right_paren) return -1;
    tok = strtok_r(right_paren + 2, " ", &save); /* field 3: state */
    for (field = 3; tok; field++) {
        if (field == 22) {
            char *end;
            unsigned long long value = strtoull(tok, &end, 10);
            if (end == tok) return -1;
            *out = (uint64_t)value;
            return 0;
        }
        tok = strtok_r(NULL, " ", &save);
    }
    return -1;
}

static int process_is_zombie(pid_t pid) {
    char path[64], line[256];
    FILE *fp;
    snprintf(path, sizeof(path), "/proc/%ld/status", (long)pid);
    fp = fopen(path, "r");
    if (!fp) return 0;
    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "State:", 6) == 0) {
            char *state = line + 6;
            while (*state == ' ' || *state == '\t') state++;
            int dead = (*state == 'Z' || *state == 'X');
            fclose(fp);
            return dead;
        }
    }
    fclose(fp);
    return 0;
}

static int read_cgroup_path(pid_t pid, char *out, size_t len) {
    char path[64], line[1024], *first, *second, *third;
    char controllers[512];
    FILE *fp;
    char fallback[MTRDMA_CGROUP_PATH_MAX] = {0};

    if (!out || len == 0) return -1;
    snprintf(path, sizeof(path), "/proc/%ld/cgroup", (long)pid);
    fp = fopen(path, "r");
    if (!fp) return -1;
    while (fgets(line, sizeof(line), fp)) {
        first = strchr(line, ':');
        if (!first) continue;
        second = strchr(first + 1, ':');
        if (!second) continue;
        third = second + 1;
        third[strcspn(third, "\r\n")] = '\0';
        snprintf(controllers, sizeof(controllers), "%.*s", (int)(second - first - 1), first + 1);
        if (strstr(controllers, "rdma") != NULL) {
            snprintf(fallback, sizeof(fallback), "%s", third);
            break;
        }
        if (first == line + 1 && second == first + 1)
            snprintf(fallback, sizeof(fallback), "%s", third);
    }
    fclose(fp);
    if (!fallback[0]) return -1;
    snprintf(out, len, "%s", fallback);
    return 0;
}

static int connect_socket(const char *path, int type) {
    int fd;
    struct sockaddr_un addr;
    struct timeval tv = {.tv_sec = MTRDMA_IO_TIMEOUT_SEC, .tv_usec = 0};
    if (strlen(path) >= sizeof(addr.sun_path)) { errno = ENAMETOOLONG; return -1; }
    fd = socket(AF_UNIX, type, 0);
    if (fd < 0) return -1;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int table_slot_valid(const mtrdma_binding_entry_t *entry, pid_t pid,
                            uint64_t start_time, uint32_t *tenant_id) {
    if (!entry || !entry->valid || entry->pid != (int32_t)pid ||
        entry->start_time != start_time || entry->tenant_id == 0)
        return 0;
    if (tenant_id) *tenant_id = entry->tenant_id;
    return 1;
}

static int lookup_table(pid_t pid, uint64_t start_time, uint32_t *tenant_id) {
    uint64_t before, after;
    unsigned int i;
    if (!g_client_table) return -1;
    /* A writer makes the sequence odd while publishing a registration. Do
     * not turn that transient state into an identity miss: with many threads
     * the old reader returned -1 immediately, causing every thread to race
     * through registration and occasionally skip destroy accounting. */
    for (unsigned int attempt = 0; attempt < 256; attempt++) {
        before = __atomic_load_n(&g_client_table->sequence, __ATOMIC_ACQUIRE);
        if (before & 1U) {
            if (attempt < 8) sched_yield(); else usleep(50);
            continue;
        }
        uint32_t found_tenant = 0;
        int found = 0;
        for (i = 0; i < MTRDMA_MAX_BINDINGS; i++) {
            if (table_slot_valid(&g_client_table->entries[i], pid, start_time,
                                 &found_tenant)) {
                found = 1;
                break;
            }
        }
        after = __atomic_load_n(&g_client_table->sequence, __ATOMIC_ACQUIRE);
        if (before != after || (after & 1U)) {
            if (attempt < 8) sched_yield(); else usleep(50);
            continue;
        }
        if (found) {
            if (tenant_id) *tenant_id = found_tenant;
            return 0;
        }
        return -1;
    }
    return -1;
}

int mtrdma_binding_client_init(void) {
    int fd;
    struct stat st;
    const char *name = env_or_default("MTRDMA_BINDING_SHM", MTRDMA_BINDING_SHM_NAME);
    if (g_client_table) return 0;
    fd = shm_open(name, O_RDONLY, 0);
    if (fd < 0) return -1;
    if (fstat(fd, &st) < 0 || st.st_size < (off_t)sizeof(mtrdma_binding_table_t)) {
        close(fd); return -1;
    }
    g_client_table_size = sizeof(mtrdma_binding_table_t);
    g_client_table = mmap(NULL, g_client_table_size, PROT_READ, MAP_SHARED, fd, 0);
    close(fd);
    if (g_client_table == MAP_FAILED) { g_client_table = NULL; return -1; }
    if (mprotect(g_client_table, g_client_table_size, PROT_READ) < 0) {
        munmap(g_client_table, g_client_table_size); g_client_table = NULL; return -1;
    }
    if (g_client_table->magic != MTRDMA_BINDING_MAGIC ||
        g_client_table->version != MTRDMA_BINDING_VERSION) {
        munmap(g_client_table, g_client_table_size); g_client_table = NULL; return -1;
    }
    return 0;
}

int mtrdma_binding_register_current(void) {
    mtrdma_register_request_t req = {0};
    mtrdma_register_response_t resp = {0};
    struct iovec iov;
    struct msghdr msg;
    pid_t pid = getpid();
    int client_fd = -1;
    int result = -1;
    uint32_t tenant_id;
    pthread_mutex_lock(&g_register_mutex);
    if (mtrdma_binding_client_init() < 0 || read_start_time(pid, &req.start_time) < 0)
        goto done;
    if (lookup_table(pid, req.start_time, &tenant_id) == 0) {
        result = 0;
        goto done;
    }
    req.magic = MTRDMA_REQUEST_MAGIC;
    req.pid = pid;
    memset(&msg, 0, sizeof(msg));
    iov.iov_base = &req; iov.iov_len = sizeof(req);
    msg.msg_iov = &iov; msg.msg_iovlen = 1;
    /* A transient daemon-busy window (periodic kernel collection on the
     * single-threaded main loop) can drop a register round-trip; retry a
     * bounded number of times, then fail closed with EPERM as before. */
    for (int attempt = 0; attempt < 3; attempt++) {
        if (attempt) usleep(175 * 1000);
        client_fd = connect_socket(env_or_default("MTRDMA_BINDING_SOCKET", MTRDMA_BINDING_SOCKET),
                                   SOCK_SEQPACKET);
        if (client_fd < 0) continue;
        if (sendmsg(client_fd, &msg, 0) != (ssize_t)sizeof(req) ||
            recv(client_fd, &resp, sizeof(resp), MSG_WAITALL) != (ssize_t)sizeof(resp)) {
            close(client_fd); client_fd = -1; continue;
        }
        if (resp.magic != MTRDMA_RESPONSE_MAGIC || resp.status != 0 ||
            resp.start_time != req.start_time || lookup_table(pid, req.start_time, &tenant_id) < 0) {
            close(client_fd); client_fd = -1; continue;
        }
        result = 0;
        break;
    }
done:
    if (client_fd >= 0) close(client_fd);
    pthread_mutex_unlock(&g_register_mutex);
    return result;
}

/* [ZC-FASTPATH] cheap binding-epoch probe (client seqlock sequence) */
unsigned long mtrdma_binding_client_epoch(void) {
    if (!g_client_table) return 0;
    return (unsigned long)__atomic_load_n(&g_client_table->sequence, __ATOMIC_ACQUIRE);
}

int mtrdma_binding_current_tenant(uint32_t *tenant_id) {
    uint64_t start_time;
    pid_t pid = getpid();
    if (!tenant_id || !mtrdma_binding_mode_enabled() ||
        read_start_time(pid, &start_time) < 0)
        return -1;
    if (mtrdma_binding_client_init() == 0 && lookup_table(pid, start_time, tenant_id) == 0)
        return 0;
    if (mtrdma_binding_register_current() == 0 && lookup_table(pid, start_time, tenant_id) == 0)
        return 0;
    return -1;
}

int mtrdma_binding_current_identity(uint32_t *tenant_id, pid_t *pid_out,
                                    uint64_t *start_time_out) {
    uint64_t start_time;
    pid_t pid = getpid();
    uint32_t tenant;
    if (read_start_time(pid, &start_time) < 0 ||
        mtrdma_binding_current_tenant(&tenant) < 0 || tenant == 0)
        return -1;
    if (tenant_id) *tenant_id = tenant;
    if (pid_out) *pid_out = pid;
    if (start_time_out) *start_time_out = start_time;
    return 0;
}

void mtrdma_binding_client_close(void) {
    if (g_client_table) munmap(g_client_table, g_client_table_size);
    g_client_table = NULL;
    g_client_table_size = 0;
}

static void load_rules_locked(void) {
    FILE *fp;
    char prefix[MTRDMA_CGROUP_PATH_MAX];
    unsigned int tenant;
    const char *path;
    if (g_rules_loaded) return;
    g_rules_loaded = 1;
    path = env_or_default("MTRDMA_BINDING_CONFIG", MTRDMA_BINDING_CONFIG);
    fp = fopen(path, "r");
    if (!fp) return;
    while (g_rule_count < MTRDMA_MAX_RULES &&
           fscanf(fp, "%255s %u", prefix, &tenant) == 2) {
        snprintf(g_rules[g_rule_count].prefix, sizeof(g_rules[0].prefix), "%s", prefix);
        g_rules[g_rule_count++].tenant_id = tenant;
    }
    fclose(fp);
}

static int save_rules_locked(void) {
    char tmp[512];
    FILE *fp;
    size_t i;
    const char *path = env_or_default("MTRDMA_BINDING_CONFIG", MTRDMA_BINDING_CONFIG);
    snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());
    fp = fopen(tmp, "w");
    if (!fp) return -1;
    for (i = 0; i < g_rule_count; i++)
        fprintf(fp, "%s %u\n", g_rules[i].prefix, g_rules[i].tenant_id);
    if (fclose(fp) != 0 || rename(tmp, path) != 0) { unlink(tmp); return -1; }
    return 0;
}

static void invalidate_server_entries_locked(void) {
    unsigned int i;
    if (!g_server_table) return;
    __atomic_add_fetch(&g_server_table->sequence, 1, __ATOMIC_RELEASE);
    for (i = 0; i < MTRDMA_MAX_BINDINGS; i++)
        __atomic_store_n(&g_server_table->entries[i].valid, 0, __ATOMIC_RELEASE);
    __atomic_add_fetch(&g_server_table->sequence, 1, __ATOMIC_RELEASE);
}

int mtrdma_binding_set_prefix(const char *prefix, uint32_t tenant_id) {
    size_t i;
    if (!prefix || prefix[0] != '/' || tenant_id == 0 || strlen(prefix) >= MTRDMA_CGROUP_PATH_MAX)
        return -1;
    pthread_mutex_lock(&g_binding_mutex);
    load_rules_locked();
    for (i = 0; i < g_rule_count; i++) {
        if (strcmp(g_rules[i].prefix, prefix) == 0) {
            g_rules[i].tenant_id = tenant_id;
            i = (save_rules_locked() == 0) ? g_rule_count : SIZE_MAX;
            if (i != SIZE_MAX) invalidate_server_entries_locked();
            pthread_mutex_unlock(&g_binding_mutex);
            return i == SIZE_MAX ? -1 : 0;
        }
    }
    if (g_rule_count == MTRDMA_MAX_RULES) { pthread_mutex_unlock(&g_binding_mutex); return -1; }
    snprintf(g_rules[g_rule_count].prefix, sizeof(g_rules[0].prefix), "%s", prefix);
    g_rules[g_rule_count++].tenant_id = tenant_id;
    i = save_rules_locked();
    if (i == 0) invalidate_server_entries_locked();
    pthread_mutex_unlock(&g_binding_mutex);
    return i == 0 ? 0 : -1;
}

int mtrdma_binding_remove_prefix(const char *prefix) {
    size_t i;
    if (!prefix) return -1;
    pthread_mutex_lock(&g_binding_mutex);
    load_rules_locked();
    for (i = 0; i < g_rule_count; i++) {
        if (strcmp(g_rules[i].prefix, prefix) == 0) {
            memmove(&g_rules[i], &g_rules[i + 1], (g_rule_count - i - 1) * sizeof(g_rules[0]));
            g_rule_count--;
            i = save_rules_locked();
            if (i == 0) invalidate_server_entries_locked();
            pthread_mutex_unlock(&g_binding_mutex);
            return i == 0 ? 0 : -1;
        }
    }
    pthread_mutex_unlock(&g_binding_mutex);
    return -1;
}

int mtrdma_binding_list_prefixes(char *buf, size_t len) {
    size_t i, used = 0;
    if (!buf || len == 0) return -1;
    pthread_mutex_lock(&g_binding_mutex);
    load_rules_locked();
    for (i = 0; i < g_rule_count; i++) {
        int n = snprintf(buf + used, len - used, "%s %u\n", g_rules[i].prefix, g_rules[i].tenant_id);
        if (n < 0 || (size_t)n >= len - used) { pthread_mutex_unlock(&g_binding_mutex); return -1; }
        used += (size_t)n;
    }
    pthread_mutex_unlock(&g_binding_mutex);
    return (int)used;
}

static int prefix_matches(const char *path, const char *prefix) {
    size_t n = strlen(prefix);
    return strncmp(path, prefix, n) == 0 &&
           (prefix[n - 1] == '/' || path[n] == '\0' || path[n] == '/');
}

static uint32_t lookup_rule_locked(const char *path) {
    size_t i, best_len = 0;
    uint32_t tenant = 0;
    load_rules_locked();
    for (i = 0; i < g_rule_count; i++) {
        size_t n = strlen(g_rules[i].prefix);
        if (n >= best_len && prefix_matches(path, g_rules[i].prefix)) {
            best_len = n;
            tenant = g_rules[i].tenant_id;
        }
    }
    return tenant;
}

int mtrdma_binding_server_init(void) {
    struct sockaddr_un addr;
    size_t size = sizeof(mtrdma_binding_table_t);
    const char *shm_name = env_or_default("MTRDMA_BINDING_SHM", MTRDMA_BINDING_SHM_NAME);
    const char *sock_name = env_or_default("MTRDMA_BINDING_SOCKET", MTRDMA_BINDING_SOCKET);
    if (g_server_table) return g_server_fd;
    if (geteuid() != 0) {
        fprintf(stderr, "[MTRDMA_BINDING] server must run as root\n");
        return -1;
    }
    g_server_shm_fd = shm_open(shm_name, O_CREAT | O_RDWR, 0660);
    if (g_server_shm_fd < 0 || ftruncate(g_server_shm_fd, (off_t)size) < 0 ||
        fchown(g_server_shm_fd, 0, 0) < 0 || fchmod(g_server_shm_fd, 0644) < 0)
        return -1;
    g_server_table = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, g_server_shm_fd, 0);
    if (g_server_table == MAP_FAILED) { g_server_table = NULL; return -1; }
    if (g_server_table->magic != MTRDMA_BINDING_MAGIC || g_server_table->version != MTRDMA_BINDING_VERSION) {
        memset(g_server_table, 0, size);
        g_server_table->magic = MTRDMA_BINDING_MAGIC;
        g_server_table->version = MTRDMA_BINDING_VERSION;
        g_server_table->capacity = MTRDMA_MAX_BINDINGS;
    }
    unlink(sock_name);
    g_server_fd = socket(AF_UNIX, SOCK_SEQPACKET, 0);
    if (g_server_fd < 0) return -1;
    {
        int passcred = 1;
        if (setsockopt(g_server_fd, SOL_SOCKET, SO_PASSCRED, &passcred, sizeof(passcred)) < 0)
            return -1;
    }
    memset(&addr, 0, sizeof(addr)); addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_name);
    if (bind(g_server_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(g_server_fd, 32) < 0)
        return -1;
    /* Registration is open to tenant UIDs; the daemon authenticates every
     * request from kernel-supplied SCM_CREDENTIALS and cgroup identity. */
    chmod(sock_name, 0666);
    pthread_mutex_lock(&g_binding_mutex); load_rules_locked(); pthread_mutex_unlock(&g_binding_mutex);
    return g_server_fd;
}

int mtrdma_binding_server_socket(void) { return g_server_fd; }

int mtrdma_binding_lookup_identity(pid_t pid, uint64_t start_time,
                                   uint32_t *tenant_id) {
    if (!g_server_table || pid <= 0 || !tenant_id) return -1;
    int result = -1;
    pthread_mutex_lock(&g_binding_mutex);
    for (unsigned int i = 0; i < MTRDMA_MAX_BINDINGS; i++) {
        mtrdma_binding_entry_t *entry = &g_server_table->entries[i];
        if (__atomic_load_n(&entry->valid, __ATOMIC_ACQUIRE) &&
            entry->pid == (int32_t)pid && entry->start_time == start_time) {
            *tenant_id = entry->tenant_id;
            result = 0;
            break;
        }
    }
    pthread_mutex_unlock(&g_binding_mutex);
    return result;
}

int mtrdma_binding_lookup_task(pid_t task_pid, pid_t *owner_pid,
                               uint32_t *tenant_id) {
    char path[64], line[256];
    FILE *fp;
    pid_t tgid = 0;
    uint64_t start_time = 0;
    int proc_found = 0;
    if (task_pid <= 0 || !tenant_id) return -1;
    snprintf(path, sizeof(path), "/proc/%ld/status", (long)task_pid);
    fp = fopen(path, "r");
    if (fp) {
        while (fgets(line, sizeof(line), fp)) {
            if (sscanf(line, "Tgid:%d", &tgid) == 1) break;
        }
        fclose(fp);
        proc_found = tgid > 0 && read_start_time(tgid, &start_time) == 0;
    }
    if (!proc_found) {
        /* RES_PID names the creating process. A dead creator remains mapped
         * only while its kernel-visible QP/MR objects are pending reclaim. */
        int found = 0;
        uint32_t found_tenant = 0;
        pid_t candidates[2] = {task_pid, 0};
        pthread_mutex_lock(&g_binding_mutex);
        for (unsigned int i = 0; i < MTRDMA_MAX_BINDINGS; i++) {
            mtrdma_binding_entry_t *e = &g_server_table->entries[i];
            if (!__atomic_load_n(&e->valid, __ATOMIC_ACQUIRE) ||
                !e->reserved[0] || e->pid != candidates[0]) continue;
            if (!found) { found = 1; found_tenant = e->tenant_id; }
            else if (found_tenant != e->tenant_id) { found = 2; break; }
        }
        pthread_mutex_unlock(&g_binding_mutex);
        if (found == 1) {
            *tenant_id = found_tenant;
            if (owner_pid) *owner_pid = task_pid;
            return 0;
        }
        return found == 2 ? -2 : -1;
    }

    int pending_conflict = 0;
    int exact_found = 0;
    uint32_t exact_tenant = 0;
    pthread_mutex_lock(&g_binding_mutex);
    for (unsigned int i = 0; i < MTRDMA_MAX_BINDINGS; i++) {
        mtrdma_binding_entry_t *e = &g_server_table->entries[i];
        if (!__atomic_load_n(&e->valid, __ATOMIC_ACQUIRE) ||
            e->pid != (int32_t)tgid) continue;
        if (e->reserved[0] && e->start_time != start_time)
            pending_conflict = 1;
        if (e->start_time == start_time) {
            exact_found = 1;
            exact_tenant = e->tenant_id;
        }
    }
    pthread_mutex_unlock(&g_binding_mutex);
    if (owner_pid) *owner_pid = tgid;
    if (pending_conflict) {
        *tenant_id = exact_found ? exact_tenant : 0;
        return -2;
    }
    if (!exact_found) return -1;
    *tenant_id = exact_tenant;
    return 0;
}

static int find_server_slot(pid_t pid, uint64_t start_time) {
    int empty = -1;
    for (unsigned int i = 0; i < MTRDMA_MAX_BINDINGS; i++) {
        mtrdma_binding_entry_t *e = &g_server_table->entries[i];
        uint64_t existing_start = 0;
        if (!__atomic_load_n(&e->valid, __ATOMIC_ACQUIRE)) {
            if (empty < 0) empty = (int)i;
            continue;
        }
        if (e->pid == (int32_t)pid && e->start_time == start_time) return (int)i;
        if (e->reserved[0]) continue; /* pending owners keep their identity slot */
        if (kill(e->pid, 0) < 0 || read_start_time(e->pid, &existing_start) < 0 ||
            existing_start != e->start_time) {
            /* Preserve the old identity until a complete RDMA snapshot proves
             * its kernel objects are gone. PID reuse gets a distinct slot. */
            e->reserved[0] = 1;
        }
    }
    return empty;
}

size_t mtrdma_binding_reap_dead(mtrdma_binding_entry_t *dead, size_t capacity) {
    size_t count = 0;
    int changed = 0;
    if (!g_server_table || !dead || capacity == 0) return 0;
    pthread_mutex_lock(&g_binding_mutex);
    __atomic_add_fetch(&g_server_table->sequence, 1, __ATOMIC_RELEASE);
    for (unsigned int i = 0; i < MTRDMA_MAX_BINDINGS && count < capacity; i++) {
        mtrdma_binding_entry_t *entry = &g_server_table->entries[i];
        uint64_t current_start = 0;
        if (!__atomic_load_n(&entry->valid, __ATOMIC_ACQUIRE)) continue;
        int alive_same = read_start_time((pid_t)entry->pid, &current_start) == 0 &&
                         current_start == entry->start_time &&
                         !process_is_zombie((pid_t)entry->pid);
        if (alive_same && !entry->reserved[0]) continue;
        if (!entry->reserved[0]) { entry->reserved[0] = 1; changed = 1; }
        dead[count++] = *entry;
    }
    if (changed) __atomic_add_fetch(&g_server_table->sequence, 1, __ATOMIC_RELEASE);
    else __atomic_add_fetch(&g_server_table->sequence, 1, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_binding_mutex);
    return count;
}

int mtrdma_binding_finalize_reclaim(pid_t pid, uint64_t start_time) {
    if (!g_server_table || pid <= 0) { errno = EINVAL; return -1; }
    int result = -1;
    pthread_mutex_lock(&g_binding_mutex);
    __atomic_add_fetch(&g_server_table->sequence, 1, __ATOMIC_RELEASE);
    for (unsigned int i = 0; i < MTRDMA_MAX_BINDINGS; i++) {
        mtrdma_binding_entry_t *entry = &g_server_table->entries[i];
        if (!__atomic_load_n(&entry->valid, __ATOMIC_ACQUIRE) ||
            entry->pid != (int32_t)pid || entry->start_time != start_time ||
            !entry->reserved[0]) continue;
        uint64_t current_start = 0;
        if (read_start_time(pid, &current_start) == 0 &&
            (current_start != start_time || !process_is_zombie(pid))) {
            errno = EBUSY; /* PID was reused or the original process is not dead */
            break;
        }
        entry->reserved[0] = 0;
        memset(entry->reserved + 1, 0, sizeof(entry->reserved) - 1);
        __atomic_store_n(&entry->valid, 0, __ATOMIC_RELEASE);
        result = 0;
        break;
    }
    __atomic_add_fetch(&g_server_table->sequence, 1, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_binding_mutex);
    if (result != 0 && errno == 0) errno = ENOENT;
    return result;
}

int mtrdma_binding_server_handle(int fd) {
    char cbuf[CMSG_SPACE(sizeof(struct ucred))];
    char cgroup[MTRDMA_CGROUP_PATH_MAX];
    mtrdma_register_request_t req;
    mtrdma_register_response_t resp = {.magic = MTRDMA_RESPONSE_MAGIC, .status = -1};
    struct iovec iov = {.iov_base = &req, .iov_len = sizeof(req)};
    struct msghdr msg;
    struct cmsghdr *cmsg;
    struct ucred *cred = NULL;
    uint64_t actual_start;
    uint32_t tenant;
    int slot;
    memset(&req, 0, sizeof(req)); memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov; msg.msg_iovlen = 1; msg.msg_control = cbuf; msg.msg_controllen = sizeof(cbuf);
    if (recvmsg(fd, &msg, MSG_WAITALL) != (ssize_t)sizeof(req)) { close(fd); return -1; }
    for (cmsg = CMSG_FIRSTHDR(&msg); cmsg; cmsg = CMSG_NXTHDR(&msg, cmsg))
        if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_CREDENTIALS) cred = (struct ucred *)CMSG_DATA(cmsg);
    if (req.magic != MTRDMA_REQUEST_MAGIC || !cred || cred->pid != req.pid ||
        read_start_time(cred->pid, &actual_start) < 0 || actual_start != req.start_time ||
        read_cgroup_path(cred->pid, cgroup, sizeof(cgroup)) < 0) goto reply;
    pthread_mutex_lock(&g_binding_mutex);
    tenant = lookup_rule_locked(cgroup);
    pthread_mutex_unlock(&g_binding_mutex);
    if (!tenant) goto reply;
    slot = find_server_slot(cred->pid, actual_start);
    if (slot < 0) goto reply;
    if (tenant_bind_process_identity(cred->pid, actual_start, tenant) != 0)
        goto reply;
    __atomic_add_fetch(&g_server_table->sequence, 1, __ATOMIC_RELEASE);
    g_server_table->entries[slot].pid = cred->pid;
    g_server_table->entries[slot].tenant_id = tenant;
    g_server_table->entries[slot].start_time = actual_start;
    g_server_table->entries[slot].generation++;
    snprintf(g_server_table->entries[slot].cgroup_path, MTRDMA_CGROUP_PATH_MAX, "%s", cgroup);
    __atomic_store_n(&g_server_table->entries[slot].valid, 1, __ATOMIC_RELEASE);
    __atomic_add_fetch(&g_server_table->sequence, 1, __ATOMIC_RELEASE);
    resp.status = 0; resp.tenant_id = tenant; resp.slot = (uint32_t)slot; resp.start_time = actual_start;
reply:
    send(fd, &resp, sizeof(resp), 0);
    close(fd);
    return resp.status == 0 ? 0 : -1;
}

void mtrdma_binding_server_close(void) {
    const char *sock_name = env_or_default("MTRDMA_BINDING_SOCKET", MTRDMA_BINDING_SOCKET);
    if (g_server_fd >= 0) close(g_server_fd);
    unlink(sock_name);
    if (g_server_table) munmap(g_server_table, sizeof(mtrdma_binding_table_t));
    if (g_server_shm_fd >= 0) close(g_server_shm_fd);
    g_server_fd = -1; g_server_shm_fd = -1; g_server_table = NULL;
}
