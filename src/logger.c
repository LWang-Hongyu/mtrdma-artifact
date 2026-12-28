#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <pthread.h>
#include <stdarg.h>
#include <unistd.h>
#include <sys/stat.h>
#include "rdma_intercept.h"


static pthread_mutex_t log_file_mutex = PTHREAD_MUTEX_INITIALIZER;


static void get_current_time_string(char *buffer, size_t size) {
    time_t now;
    struct tm *tm_info;
    struct timespec ts;

    time(&now);
    tm_info = localtime(&now);
    clock_gettime(CLOCK_REALTIME, &ts);

    snprintf(buffer, size, "%04d-%02d-%02d %02d:%02d:%02d.%03ld",
             tm_info->tm_year + 1900, tm_info->tm_mon + 1, tm_info->tm_mday,
             tm_info->tm_hour, tm_info->tm_min, tm_info->tm_sec,
             ts.tv_nsec / 1000000);
}


static const char *get_log_level_string(log_level_t level) {
    switch (level) {
        case LOG_LEVEL_DEBUG: return "DEBUG";
        case LOG_LEVEL_INFO:  return "INFO";
        case LOG_LEVEL_WARN:  return "WARN";
        case LOG_LEVEL_ERROR: return "ERROR";
        case LOG_LEVEL_FATAL: return "FATAL";
        default:              return "UNKNOWN";
    }
}


static int ensure_log_directory(const char *log_path) {
    char dir_path[MAX_CONFIG_FILE_PATH];
    char *last_slash;


    strncpy(dir_path, log_path, sizeof(dir_path) - 1);
    dir_path[sizeof(dir_path) - 1] = '\0';


    last_slash = strrchr(dir_path, '/');
    if (last_slash && last_slash != dir_path) {
        *last_slash = '\0';


        struct stat st;
        if (stat(dir_path, &st) != 0) {

            if (mkdir(dir_path, 0755) != 0 && errno != EEXIST) {
                return -1;
            }
        }
    }

    return 0;
}


void rdma_intercept_log_internal(log_level_t level, const char *file, int line,
                                const char *func, const char *format, ...) {
    if (!g_intercept_state.initialized || level < g_intercept_state.config.log_level) {
        return;
    }

    va_list args;
    char time_str[64];
    const char *level_str;
    char local_buffer[MAX_LOG_BUFFER_SIZE];


    va_start(args, format);
    vsnprintf(local_buffer, sizeof(local_buffer), format, args);
    va_end(args);


    get_current_time_string(time_str, sizeof(time_str));


    level_str = get_log_level_string(level);


    if (g_intercept_state.log_file) {
        pthread_mutex_lock(&log_file_mutex);
        if (g_intercept_state.log_file) {
            if (g_intercept_state.config.log_level <= LOG_LEVEL_DEBUG) {

                fprintf(g_intercept_state.log_file, "[%s] [%s] [PID:%d] [%s:%d] %s: %s\n",
                        time_str, level_str, getpid(), file, line, func, local_buffer);
            } else {

                fprintf(g_intercept_state.log_file, "[%s] [%s] [PID:%d] %s\n",
                        time_str, level_str, getpid(), local_buffer);
            }

            if (level >= LOG_LEVEL_ERROR || g_intercept_state.config.log_level <= LOG_LEVEL_DEBUG) {
                fflush(g_intercept_state.log_file);
            }
        }
        pthread_mutex_unlock(&log_file_mutex);
    }


    if (level == LOG_LEVEL_FATAL) {
        fprintf(stderr, "[RDMA_INTERCEPT] [%s] %s\n", level_str, local_buffer);
    }
}


int rdma_intercept_set_log_level(log_level_t level) {
    if (level < LOG_LEVEL_DEBUG || level > LOG_LEVEL_FATAL) {
        return -1;
    }

    g_intercept_state.config.log_level = level;
    rdma_intercept_log(LOG_LEVEL_INFO, "Log level changed to %s", get_log_level_string(level));
    return 0;
}


log_level_t rdma_intercept_get_log_level(void) {
    return g_intercept_state.config.log_level;
}


int rdma_intercept_set_log_file(const char *log_file_path) {
    if (!log_file_path || strlen(log_file_path) >= MAX_CONFIG_FILE_PATH) {
        return -1;
    }


    if (ensure_log_directory(log_file_path) != 0) {
        return -1;
    }

    pthread_mutex_lock(&log_file_mutex);


    if (g_intercept_state.log_file && g_intercept_state.log_file != stdout) {
        fclose(g_intercept_state.log_file);
    }


    FILE *new_file = fopen(log_file_path, "a");
    if (!new_file) {
        pthread_mutex_unlock(&log_file_mutex);
        return -1;
    }


    strncpy(g_intercept_state.config.log_file_path, log_file_path, MAX_CONFIG_FILE_PATH - 1);
    g_intercept_state.config.log_file_path[MAX_CONFIG_FILE_PATH - 1] = '\0';
    g_intercept_state.log_file = new_file;

    pthread_mutex_unlock(&log_file_mutex);

    rdma_intercept_log(LOG_LEVEL_INFO, "Log file changed to %s", log_file_path);
    return 0;
}


int rdma_intercept_rotate_log(void) {
    if (!g_intercept_state.log_file || !g_intercept_state.config.log_file_path[0]) {
        return -1;
    }

    pthread_mutex_lock(&log_file_mutex);


    fclose(g_intercept_state.log_file);


    char backup_path[MAX_CONFIG_FILE_PATH + 32];
    time_t now = time(NULL);
    struct tm *tm_info = localtime(&now);

    snprintf(backup_path, sizeof(backup_path), "%s.%04d%02d%02d-%02d%02d%02d",
             g_intercept_state.config.log_file_path,
             tm_info->tm_year + 1900, tm_info->tm_mon + 1, tm_info->tm_mday,
             tm_info->tm_hour, tm_info->tm_min, tm_info->tm_sec);


    rename(g_intercept_state.config.log_file_path, backup_path);


    FILE *new_file = fopen(g_intercept_state.config.log_file_path, "a");
    if (!new_file) {

        rename(backup_path, g_intercept_state.config.log_file_path);
        pthread_mutex_unlock(&log_file_mutex);
        return -1;
    }

    g_intercept_state.log_file = new_file;

    pthread_mutex_unlock(&log_file_mutex);

    rdma_intercept_log(LOG_LEVEL_INFO, "Log rotated to %s", backup_path);
    return 0;
}


void rdma_intercept_get_log_stats(size_t *total_messages, size_t *error_count,
                                 size_t *warn_count, time_t *start_time) {
    static size_t message_count = 0;
    static size_t err_count = 0;
    static size_t wrn_count = 0;
    static time_t log_start_time = 0;
    static pthread_mutex_t stats_mutex = PTHREAD_MUTEX_INITIALIZER;

    pthread_mutex_lock(&stats_mutex);

    if (log_start_time == 0) {
        log_start_time = time(NULL);
    }

    if (total_messages) *total_messages = message_count;
    if (error_count) *error_count = err_count;
    if (warn_count) *warn_count = wrn_count;
    if (start_time) *start_time = log_start_time;

    pthread_mutex_unlock(&stats_mutex);
}


void rdma_intercept_log_qp_creation(const qp_creation_info_t *info) {
    if (!g_intercept_state.initialized ||
        !g_intercept_state.config.log_qp_creation ||
        !info) {
        return;
    }

    char time_str[64];
    struct tm *tm_info;


    tm_info = localtime(&info->timestamp);
    snprintf(time_str, sizeof(time_str), "%04d-%02d-%02d %02d:%02d:%02d",
             tm_info->tm_year + 1900, tm_info->tm_mon + 1, tm_info->tm_mday,
             tm_info->tm_hour, tm_info->tm_min, tm_info->tm_sec);


    if (g_intercept_state.log_file) {
        pthread_mutex_lock(&log_file_mutex);
        if (g_intercept_state.log_file) {
            fprintf(g_intercept_state.log_file, "===== QP Creation Event =====\n");
            fprintf(g_intercept_state.log_file, "[Timestamp] %s\n", time_str);
            fprintf(g_intercept_state.log_file, "[PID] %d\n", info->pid);
            fprintf(g_intercept_state.log_file, "[TID] %lu\n", info->tid);
            fprintf(g_intercept_state.log_file, "[QP Address] %p\n", info->pd ? info->pd : NULL);
            fprintf(g_intercept_state.log_file, "[Context] %p\n", info->context);
            fprintf(g_intercept_state.log_file, "[QP Type] %d\n", info->qp_type);
            fprintf(g_intercept_state.log_file, "[Max Send WR] %u\n", info->max_send_wr);
            fprintf(g_intercept_state.log_file, "[Max Recv WR] %u\n", info->max_recv_wr);
            fprintf(g_intercept_state.log_file, "[Max Send SGE] %u\n", info->max_send_sge);
            fprintf(g_intercept_state.log_file, "[Max Recv SGE] %u\n", info->max_recv_sge);
            fprintf(g_intercept_state.log_file, "[Max Inline Data] %u bytes\n", info->max_inline_data);
            fprintf(g_intercept_state.log_file, "[Send CQ] %p\n", info->send_cq);
            fprintf(g_intercept_state.log_file, "[Recv CQ] %p\n", info->recv_cq);
            fprintf(g_intercept_state.log_file, "[SRQ] %p\n", info->srq);
            fprintf(g_intercept_state.log_file, "=============================\n");

            if (g_intercept_state.config.log_level <= LOG_LEVEL_DEBUG) {
                fflush(g_intercept_state.log_file);
            }
        }
        pthread_mutex_unlock(&log_file_mutex);
    }
}


void rdma_intercept_log(log_level_t level, const char *format, ...) {
    if (!g_intercept_state.initialized || level < g_intercept_state.config.log_level) {
        return;
    }

    va_list args;
    char time_str[64];
    const char *level_str;
    char local_buffer[MAX_LOG_BUFFER_SIZE];


    va_start(args, format);
    vsnprintf(local_buffer, sizeof(local_buffer), format, args);
    va_end(args);


    get_current_time_string(time_str, sizeof(time_str));


    level_str = get_log_level_string(level);


    if (g_intercept_state.log_file) {
        pthread_mutex_lock(&log_file_mutex);
        if (g_intercept_state.log_file) {
            fprintf(g_intercept_state.log_file, "[%s] [%s] [PID:%d] %s\n",
                    time_str, level_str, getpid(), local_buffer);

            if (level >= LOG_LEVEL_ERROR || g_intercept_state.config.log_level <= LOG_LEVEL_DEBUG) {
                fflush(g_intercept_state.log_file);
            }
        }
        pthread_mutex_unlock(&log_file_mutex);
    }
}
