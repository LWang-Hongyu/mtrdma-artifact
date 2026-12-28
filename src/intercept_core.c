#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>
#include <stdarg.h>
#include "rdma_intercept.h"


intercept_state_t g_intercept_state = {
    .initialized = false,
    .config = {
        .enable_intercept = true,
        .log_qp_creation = true,
        .log_all_operations = false,
        .log_level = LOG_LEVEL_INFO,
        .log_file_path = "/tmp/rdma_intercept.log",


        .enable_qp_control = false,
        .max_qp_per_process = 100,
        .max_send_wr_limit = 1024,
        .max_recv_wr_limit = 1024,
        .allow_rc_qp = true,
        .allow_uc_qp = true,
        .allow_ud_qp = true,
        .allow_rq_qp = true,


        .max_global_qp = 1000,


        .enable_mr_control = false,
        .max_mr_per_process = 1000,
        .max_memory_per_process = 1024ULL * 1024ULL * 1024ULL * 10ULL
    },
    .log_file = NULL,
    .log_mutex = PTHREAD_MUTEX_INITIALIZER,
    .resource_mutex = PTHREAD_MUTEX_INITIALIZER,
    .qp_count = 0,
    .qp_list = NULL,
    .mr_count = 0,
    .memory_used = 0,
    .mr_list = NULL
};


typedef struct ibv_qp *(*ibv_create_qp_fn)(struct ibv_pd *, struct ibv_qp_init_attr *);
typedef struct ibv_qp *(*ibv_create_qp_ex_fn)(struct ibv_context *, struct ibv_qp_init_attr_ex *);
typedef struct ibv_mr *(*ibv_reg_mr_fn)(struct ibv_pd *, void *, size_t, int);
typedef int (*ibv_dereg_mr_fn)(struct ibv_mr *);


static ibv_create_qp_fn real_ibv_create_qp = NULL;
static ibv_create_qp_ex_fn real_ibv_create_qp_ex = NULL;
static ibv_reg_mr_fn real_ibv_reg_mr = NULL;
static ibv_dereg_mr_fn real_ibv_dereg_mr = NULL;


pthread_once_t init_once = PTHREAD_ONCE_INIT;


void init_if_needed(void) {

    const char *env_var = getenv("RDMA_INTERCEPT_ENABLE");
    if (!env_var || strcmp(env_var, "1") != 0) {
        return;
    }


    if (rdma_intercept_init() != 0) {

        fprintf(stderr, "[RDMA_INTERCEPT] Initialization failed; interception disabled\n");
    }
}


int rdma_intercept_init(void) {
    if (g_intercept_state.initialized) {
        return 0;
    }

    errno = 0;


    rdma_intercept_load_config(NULL);


    g_intercept_state.log_file = fopen(g_intercept_state.config.log_file_path, "a");
    if (!g_intercept_state.log_file) {
        fprintf(stderr, "[RDMA_INTERCEPT] Failed to open log file: %s\n",
                g_intercept_state.config.log_file_path);
        errno = EIO;
        return -1;
    }


    void *libibverbs = dlopen("libibverbs.so", RTLD_LAZY);
    if (!libibverbs) {
        fprintf(stderr, "[RDMA_INTERCEPT] Failed to open libibverbs.so: %s\n", dlerror());
        fclose(g_intercept_state.log_file);
        errno = ENOSYS;
        return -1;
    }


    dlerror();
    real_ibv_create_qp = (ibv_create_qp_fn)dlsym(libibverbs, "ibv_create_qp");

    if (!real_ibv_create_qp) {
        fprintf(stderr, "[RDMA_INTERCEPT] Failed to find ibv_create_qp in libibverbs: %s\n", dlerror());
        dlclose(libibverbs);
        fclose(g_intercept_state.log_file);
        errno = ENOSYS;
        return -1;
    }

    fprintf(stderr, "[RDMA_INTERCEPT] Found ibv_create_qp in libibverbs at: %p\n", real_ibv_create_qp);


    dlerror();
    real_ibv_create_qp_ex = (ibv_create_qp_ex_fn)dlsym(libibverbs, "ibv_create_qp_ex");
    dlerror();


    dlerror();
    real_ibv_reg_mr = (ibv_reg_mr_fn)dlsym(libibverbs, "ibv_reg_mr");

    if (!real_ibv_reg_mr) {
        fprintf(stderr, "[RDMA_INTERCEPT] Failed to find ibv_reg_mr in libibverbs: %s\n", dlerror());
        dlclose(libibverbs);
        fclose(g_intercept_state.log_file);
        errno = ENOSYS;
        return -1;
    }


    dlerror();
    real_ibv_dereg_mr = (ibv_dereg_mr_fn)dlsym(libibverbs, "ibv_dereg_mr");

    if (!real_ibv_dereg_mr) {
        fprintf(stderr, "[RDMA_INTERCEPT] Failed to find ibv_dereg_mr in libibverbs: %s\n", dlerror());
        dlclose(libibverbs);
        fclose(g_intercept_state.log_file);
        errno = ENOSYS;
        return -1;
    }

    fprintf(stderr, "[RDMA_INTERCEPT] Found ibv_reg_mr in libibverbs at: %p\n", real_ibv_reg_mr);
    fprintf(stderr, "[RDMA_INTERCEPT] Found ibv_dereg_mr in libibverbs at: %p\n", real_ibv_dereg_mr);


    dlclose(libibverbs);

    fprintf(g_intercept_state.log_file, "[INFO] RDMA Intercept initialized successfully\n");
    fprintf(g_intercept_state.log_file, "[INFO] ibv_create_qp: %p\n", real_ibv_create_qp);
    fprintf(g_intercept_state.log_file, "[INFO] ibv_create_qp_ex: %p\n", real_ibv_create_qp_ex);
    fprintf(g_intercept_state.log_file, "[INFO] ibv_reg_mr: %p\n", real_ibv_reg_mr);
    fprintf(g_intercept_state.log_file, "[INFO] ibv_dereg_mr: %p\n", real_ibv_dereg_mr);

    g_intercept_state.initialized = true;
    return 0;
}


void rdma_intercept_cleanup(void) {
    if (!g_intercept_state.initialized) {
        return;
    }

    if (g_intercept_state.log_file) {
        fprintf(g_intercept_state.log_file, "[INFO] RDMA Intercept cleanup\n");
        fclose(g_intercept_state.log_file);
        g_intercept_state.log_file = NULL;
    }

    g_intercept_state.initialized = false;
}


const char *rdma_intercept_version(void) {
    static const char *version = "1.0.0";
    return version;
}


bool rdma_intercept_is_enabled(void) {
    return g_intercept_state.initialized && g_intercept_state.config.enable_intercept;
}


__attribute__((constructor))
static void intercept_constructor(void) {

}
