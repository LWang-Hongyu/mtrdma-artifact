#ifndef RDMA_INTERCEPT_H
#define RDMA_INTERCEPT_H


#ifdef NO_DEBUG
  #include <stdio.h>
  #define debug_fprintf(stream, fmt, ...) ((void)0)
  #define INTERCEPT_LOG(stream, ...) ((void)0)
#else
  #define debug_fprintf(stream, fmt, ...) fprintf(stream, fmt, ##__VA_ARGS__)
  #define INTERCEPT_LOG(stream, ...) fprintf(stream, ##__VA_ARGS__)
#endif

#include <stdint.h>
#include <stdbool.h>
#include <infiniband/verbs.h>

#ifdef __cplusplus
extern "C" {
#endif


#define RDMA_INTERCEPT_VERSION_MAJOR 1
#define RDMA_INTERCEPT_VERSION_MINOR 0
#define RDMA_INTERCEPT_VERSION_PATCH 0


#define MAX_LOG_BUFFER_SIZE 4096
#define MAX_CONFIG_FILE_PATH 256
#define MAX_INTERCEPT_FUNCTIONS 64


typedef enum {
    LOG_LEVEL_DEBUG = 0,
    LOG_LEVEL_INFO = 1,
    LOG_LEVEL_WARN = 2,
    LOG_LEVEL_ERROR = 3,
    LOG_LEVEL_FATAL = 4
} log_level_t;


typedef struct {
    bool enable_intercept;
    bool log_qp_creation;
    bool log_all_operations;
    log_level_t log_level;
    char log_file_path[MAX_CONFIG_FILE_PATH];


    bool enable_qp_control;
    uint32_t max_qp_per_process;
    uint32_t max_send_wr_limit;
    uint32_t max_recv_wr_limit;
    bool allow_rc_qp;
    bool allow_uc_qp;
    bool allow_ud_qp;
    bool allow_rq_qp;


    uint32_t max_global_qp;


    bool enable_mr_control;
    uint32_t max_mr_per_process;
    uint64_t max_memory_per_process;


    bool enable_mr_rate_limit;
    uint32_t max_mr_ops_per_sec;
    uint32_t mr_rate_limit_window_ms;
} intercept_config_t;


typedef struct {
    time_t timestamp;
    pid_t pid;
    pthread_t tid;
    struct ibv_context *context;
    struct ibv_qp_init_attr *init_attr;
    struct ibv_pd *pd;
    struct ibv_cq *send_cq;
    struct ibv_cq *recv_cq;
    struct ibv_srq *srq;
    int qp_type;
    uint32_t max_send_wr;
    uint32_t max_recv_wr;
    uint32_t max_send_sge;
    uint32_t max_recv_sge;
    uint32_t max_inline_data;
} qp_creation_info_t;


typedef struct {
    bool initialized;
    intercept_config_t config;
    FILE *log_file;
    pthread_mutex_t log_mutex;
    pthread_mutex_t resource_mutex;
    void *original_functions[MAX_INTERCEPT_FUNCTIONS];


    uint32_t qp_count;
    void *qp_list;


    uint32_t mr_count;
    uint64_t memory_used;
    void *mr_list;


    pthread_mutex_t mr_rate_mutex;
    uint64_t mr_op_count;
    struct timespec mr_window_start;
} intercept_state_t;


extern intercept_state_t g_intercept_state;


extern pthread_once_t init_once;
extern void init_if_needed(void);


int rdma_intercept_init(void);
void rdma_intercept_cleanup(void);


int rdma_intercept_load_config(const char *config_file);
int rdma_intercept_set_config(const intercept_config_t *config);
void rdma_intercept_get_config(intercept_config_t *config);


void rdma_intercept_log(log_level_t level, const char *format, ...);
void rdma_intercept_log_qp_creation(const qp_creation_info_t *info);


const char *rdma_intercept_version(void);
bool rdma_intercept_is_enabled(void);


struct ibv_qp *ibv_create_qp_intercept(struct ibv_pd *pd, struct ibv_qp_init_attr *qp_init_attr);
struct ibv_qp *ibv_create_qp_ex_intercept(struct ibv_context *context, struct ibv_qp_init_attr_ex *qp_init_attr_ex);
struct ibv_mr *ibv_reg_mr_intercept(struct ibv_pd *pd, void *addr, size_t length, int access);
int ibv_dereg_mr_intercept(struct ibv_mr *mr);

#ifdef __cplusplus
}
#endif

#endif /* RDMA_INTERCEPT_H */
