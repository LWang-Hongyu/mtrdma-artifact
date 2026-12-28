#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <unistd.h>
#include <errno.h>
#include "dynamic_policy.h"
#include "shm/shared_memory.h"
#include "shm/shared_memory_tenant.h"


static dynamic_policy_config_t g_policy_config;
static pthread_mutex_t g_policy_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_t g_adjust_thread;
static volatile int g_running = 0;


#define DEFAULT_MAX_QP_PER_PROCESS 100
#define DEFAULT_MAX_GLOBAL_QP 1000
#define DEFAULT_MAX_MR_PER_PROCESS 1000
#define DEFAULT_MAX_GLOBAL_MR 10000
#define DEFAULT_MAX_MEMORY_PER_PROCESS (10ULL * 1024 * 1024 * 1024)  // 10GB
#define DEFAULT_ADJUST_INTERVAL 60


static void init_default_rule(policy_rule_t *rule, enum resource_type resource) {
    memset(rule, 0, sizeof(policy_rule_t));
    rule->rule_id = resource;
    rule->type = POLICY_TYPE_STATIC;
    rule->resource = resource;
    rule->priority = 1;
    rule->created_at = time(NULL);
    rule->expires_at = 0;
    rule->enabled = true;
}


static void set_default_config(dynamic_policy_config_t *config) {
    memset(config, 0, sizeof(dynamic_policy_config_t));


    init_default_rule(&config->qp_policy, RESOURCE_QP);
    config->qp_policy.limit.max_per_process = DEFAULT_MAX_QP_PER_PROCESS;
    config->qp_policy.limit.max_global = DEFAULT_MAX_GLOBAL_QP;


    init_default_rule(&config->mr_policy, RESOURCE_MR);
    config->mr_policy.limit.max_per_process = DEFAULT_MAX_MR_PER_PROCESS;
    config->mr_policy.limit.max_global = DEFAULT_MAX_GLOBAL_MR;


    init_default_rule(&config->cq_policy, RESOURCE_CQ);
    config->cq_policy.limit.max_per_process = DEFAULT_MAX_QP_PER_PROCESS;
    config->cq_policy.limit.max_global = DEFAULT_MAX_GLOBAL_QP;


    init_default_rule(&config->pd_policy, RESOURCE_PD);
    config->pd_policy.limit.max_per_process = 100;
    config->pd_policy.limit.max_global = 1000;


    init_default_rule(&config->memory_policy, RESOURCE_MEMORY);
    config->memory_policy.limit.max_memory = DEFAULT_MAX_MEMORY_PER_PROCESS;


    config->auto_adjust = false;
    config->adjust_interval = DEFAULT_ADJUST_INTERVAL;
    config->high_watermark = 0.8f;
    config->low_watermark = 0.2f;
}


static void *adjust_thread_func(void *arg) {
    (void)arg;

    while (g_running) {
        sleep(g_policy_config.adjust_interval);

        if (!g_running) break;

        if (g_policy_config.auto_adjust) {
            pthread_mutex_lock(&g_policy_mutex);
            dynamic_policy_adjust();
            pthread_mutex_unlock(&g_policy_mutex);
        }
    }

    return NULL;
}


int dynamic_policy_init(void) {
    fprintf(stderr, "[DYNAMIC_POLICY] Initializing dynamic policy module\n");

    pthread_mutex_lock(&g_policy_mutex);


    set_default_config(&g_policy_config);


    if (shm_init() != 0) {
        fprintf(stderr, "[DYNAMIC_POLICY] Failed to initialize shared memory\n");
        pthread_mutex_unlock(&g_policy_mutex);
        return -1;
    }


    shm_set_global_limits(
        g_policy_config.qp_policy.limit.max_global,
        g_policy_config.mr_policy.limit.max_global,
        g_policy_config.memory_policy.limit.max_memory
    );

    pthread_mutex_unlock(&g_policy_mutex);


    g_running = 1;
    if (pthread_create(&g_adjust_thread, NULL, adjust_thread_func, NULL) != 0) {
        fprintf(stderr, "[DYNAMIC_POLICY] Failed to create auto-adjust thread\n");
        return -1;
    }

    fprintf(stderr, "[DYNAMIC_POLICY] Dynamic policy module initialized\n");
    return 0;
}


void dynamic_policy_cleanup(void) {
    fprintf(stderr, "[DYNAMIC_POLICY] Cleaning up dynamic policy module\n");

    g_running = 0;
    pthread_join(g_adjust_thread, NULL);

    pthread_mutex_lock(&g_policy_mutex);
    memset(&g_policy_config, 0, sizeof(g_policy_config));
    pthread_mutex_unlock(&g_policy_mutex);
}


int dynamic_policy_load_config(const char *config_path) {
    fprintf(stderr, "[DYNAMIC_POLICY] Loading policy config: %s\n", config_path);

    FILE *fp = fopen(config_path, "r");
    if (!fp) {
        fprintf(stderr, "[DYNAMIC_POLICY] Cannot open config file: %s\n", config_path);
        return -1;
    }

    pthread_mutex_lock(&g_policy_mutex);

    char line[256];
    while (fgets(line, sizeof(line), fp)) {

        if (line[0] == '#' || line[0] == '\n') continue;

        char key[64];
        uint32_t val;
        if (sscanf(line, "%63s %u", key, &val) == 2) {
            if (strcmp(key, "max_qp_per_process") == 0) {
                g_policy_config.qp_policy.limit.max_per_process = val;
            } else if (strcmp(key, "max_global_qp") == 0) {
                g_policy_config.qp_policy.limit.max_global = val;
            } else if (strcmp(key, "max_mr_per_process") == 0) {
                g_policy_config.mr_policy.limit.max_per_process = val;
            } else if (strcmp(key, "max_global_mr") == 0) {
                g_policy_config.mr_policy.limit.max_global = val;
            } else if (strcmp(key, "max_memory_mb") == 0) {
                g_policy_config.memory_policy.limit.max_memory = (uint64_t)val * 1024 * 1024;
            } else if (strcmp(key, "auto_adjust") == 0) {
                g_policy_config.auto_adjust = val;
            } else if (strcmp(key, "adjust_interval") == 0) {
                g_policy_config.adjust_interval = val;
            }
        }
    }

    pthread_mutex_unlock(&g_policy_mutex);
    fclose(fp);

    fprintf(stderr, "[DYNAMIC_POLICY] Policy config loaded\n");
    return 0;
}


int dynamic_policy_save_config(const char *config_path) {
    fprintf(stderr, "[DYNAMIC_POLICY] Saving policy config: %s\n", config_path);

    pthread_mutex_lock(&g_policy_mutex);

    FILE *fp = fopen(config_path, "w");
    if (!fp) {
        fprintf(stderr, "[DYNAMIC_POLICY] Cannot write config file: %s\n", config_path);
        pthread_mutex_unlock(&g_policy_mutex);
        return -1;
    }

    fprintf(fp, "# RDMA Dynamic Policy Configuration\n");
    fprintf(fp, "max_qp_per_process %u\n", g_policy_config.qp_policy.limit.max_per_process);
    fprintf(fp, "max_global_qp %u\n", g_policy_config.qp_policy.limit.max_global);
    fprintf(fp, "max_mr_per_process %u\n", g_policy_config.mr_policy.limit.max_per_process);
    fprintf(fp, "max_global_mr %u\n", g_policy_config.mr_policy.limit.max_global);
    fprintf(fp, "max_memory_mb %llu\n",
            (unsigned long long)(g_policy_config.memory_policy.limit.max_memory / (1024*1024)));
    fprintf(fp, "auto_adjust %d\n", g_policy_config.auto_adjust ? 1 : 0);
    fprintf(fp, "adjust_interval %u\n", g_policy_config.adjust_interval);

    pthread_mutex_unlock(&g_policy_mutex);
    fclose(fp);

    fprintf(stderr, "[DYNAMIC_POLICY] Policy config saved\n");
    return 0;
}


int dynamic_policy_set_limit(enum resource_type resource, const resource_limit_t *limit) {
    if (!limit) return -1;

    pthread_mutex_lock(&g_policy_mutex);

    switch (resource) {
        case RESOURCE_QP:
            memcpy(&g_policy_config.qp_policy.limit, limit, sizeof(resource_limit_t));
            break;
        case RESOURCE_MR:
            memcpy(&g_policy_config.mr_policy.limit, limit, sizeof(resource_limit_t));
            break;
        case RESOURCE_CQ:
            memcpy(&g_policy_config.cq_policy.limit, limit, sizeof(resource_limit_t));
            break;
        case RESOURCE_PD:
            memcpy(&g_policy_config.pd_policy.limit, limit, sizeof(resource_limit_t));
            break;
        case RESOURCE_MEMORY:
            memcpy(&g_policy_config.memory_policy.limit, limit, sizeof(resource_limit_t));
            break;
        default:
            pthread_mutex_unlock(&g_policy_mutex);
            return -1;
    }


    shm_set_global_limits(
        g_policy_config.qp_policy.limit.max_global,
        g_policy_config.mr_policy.limit.max_global,
        g_policy_config.memory_policy.limit.max_memory
    );

    pthread_mutex_unlock(&g_policy_mutex);

    fprintf(stderr, "[DYNAMIC_POLICY] Resource limit updated: resource=%d\n", resource);
    return 0;
}


int dynamic_policy_get_limit(enum resource_type resource, resource_limit_t *limit) {
    if (!limit) return -1;

    pthread_mutex_lock(&g_policy_mutex);

    switch (resource) {
        case RESOURCE_QP:
            memcpy(limit, &g_policy_config.qp_policy.limit, sizeof(resource_limit_t));
            break;
        case RESOURCE_MR:
            memcpy(limit, &g_policy_config.mr_policy.limit, sizeof(resource_limit_t));
            break;
        case RESOURCE_CQ:
            memcpy(limit, &g_policy_config.cq_policy.limit, sizeof(resource_limit_t));
            break;
        case RESOURCE_PD:
            memcpy(limit, &g_policy_config.pd_policy.limit, sizeof(resource_limit_t));
            break;
        case RESOURCE_MEMORY:
            memcpy(limit, &g_policy_config.memory_policy.limit, sizeof(resource_limit_t));
            break;
        default:
            pthread_mutex_unlock(&g_policy_mutex);
            return -1;
    }

    pthread_mutex_unlock(&g_policy_mutex);
    return 0;
}


bool dynamic_policy_check_limit(enum resource_type resource,
                                 uint32_t current_usage,
                                 uint32_t requested_amount) {
    resource_limit_t limit;
    if (dynamic_policy_get_limit(resource, &limit) != 0) {
        return false;
    }


    resource_usage_t global_usage;
    shm_get_global_resources(&global_usage);


    uint32_t global_current = 0;
    switch (resource) {
        case RESOURCE_QP: global_current = global_usage.qp_count; break;
        case RESOURCE_MR: global_current = global_usage.mr_count; break;
        default: break;
    }

    if (global_current + requested_amount > limit.max_global) {
        fprintf(stderr, "[DYNAMIC_POLICY] Exceeded global limit: current=%u, request=%u, limit=%u\n",
                global_current, requested_amount, limit.max_global);
        return true;
    }


    if (current_usage + requested_amount > limit.max_per_process) {
        fprintf(stderr, "[DYNAMIC_POLICY] Exceeded per-process limit: current=%u, request=%u, limit=%u\n",
                current_usage, requested_amount, limit.max_per_process);
        return true;
    }

    return false;
}


int dynamic_policy_update(const dynamic_policy_config_t *config) {
    if (!config) return -1;

    pthread_mutex_lock(&g_policy_mutex);
    memcpy(&g_policy_config, config, sizeof(dynamic_policy_config_t));


    shm_set_global_limits(
        g_policy_config.qp_policy.limit.max_global,
        g_policy_config.mr_policy.limit.max_global,
        g_policy_config.memory_policy.limit.max_memory
    );

    pthread_mutex_unlock(&g_policy_mutex);

    fprintf(stderr, "[DYNAMIC_POLICY] Policy hot-reloaded\n");
    return 0;
}


int dynamic_policy_get_config(dynamic_policy_config_t *config) {
    if (!config) return -1;

    pthread_mutex_lock(&g_policy_mutex);
    memcpy(config, &g_policy_config, sizeof(dynamic_policy_config_t));
    pthread_mutex_unlock(&g_policy_mutex);

    return 0;
}


int dynamic_policy_set_auto_adjust(bool enable,
                                    uint32_t interval,
                                    float high_watermark,
                                    float low_watermark) {
    pthread_mutex_lock(&g_policy_mutex);

    g_policy_config.auto_adjust = enable;
    if (interval > 0) {
        g_policy_config.adjust_interval = interval;
    }
    if (high_watermark > 0.0f && high_watermark <= 1.0f) {
        g_policy_config.high_watermark = high_watermark;
    }
    if (low_watermark >= 0.0f && low_watermark < 1.0f) {
        g_policy_config.low_watermark = low_watermark;
    }

    pthread_mutex_unlock(&g_policy_mutex);

    fprintf(stderr, "[DYNAMIC_POLICY] Auto-adjust parameters: enable=%d, interval=%u, high=%.2f, low=%.2f\n",
            enable, interval, high_watermark, low_watermark);
    return 0;
}


int dynamic_policy_adjust(void) {
    pthread_mutex_lock(&g_policy_mutex);


    resource_usage_t global_usage;
    shm_get_global_resources(&global_usage);


    if (g_policy_config.qp_policy.limit.max_global > 0) {
        float qp_usage_rate = (float)global_usage.qp_count / g_policy_config.qp_policy.limit.max_global;

        if (qp_usage_rate > g_policy_config.high_watermark) {
            fprintf(stderr, "[DYNAMIC_POLICY] High QP utilization (%.2f%%); consider raising limit\n",
                    qp_usage_rate * 100);

        } else if (qp_usage_rate < g_policy_config.low_watermark) {
            fprintf(stderr, "[DYNAMIC_POLICY] Low QP utilization (%.2f%%); consider lowering limit\n",
                    qp_usage_rate * 100);
        }
    }

    pthread_mutex_unlock(&g_policy_mutex);

    return 0;
}


void dynamic_policy_print_config(void) {
    pthread_mutex_lock(&g_policy_mutex);

    fprintf(stderr, "\n========== Dynamic Policy Configuration ==========\n");
    fprintf(stderr, "QP policy: max_per_process=%u, max_global=%u, enabled=%d\n",
            g_policy_config.qp_policy.limit.max_per_process,
            g_policy_config.qp_policy.limit.max_global,
            g_policy_config.qp_policy.enabled);
    fprintf(stderr, "MR policy: max_per_process=%u, max_global=%u, enabled=%d\n",
            g_policy_config.mr_policy.limit.max_per_process,
            g_policy_config.mr_policy.limit.max_global,
            g_policy_config.mr_policy.enabled);
    fprintf(stderr, "Memory policy: max_memory=%llu, enabled=%d\n",
            (unsigned long long)g_policy_config.memory_policy.limit.max_memory,
            g_policy_config.memory_policy.enabled);
    fprintf(stderr, "Auto-adjust: enable=%d, interval=%u, high=%.2f, low=%.2f\n",
            g_policy_config.auto_adjust,
            g_policy_config.adjust_interval,
            g_policy_config.high_watermark,
            g_policy_config.low_watermark);
    fprintf(stderr, "==================================\n\n");

    pthread_mutex_unlock(&g_policy_mutex);
}


static tenant_policy_t g_tenant_policies[MAX_TENANTS] = {0};
static pthread_mutex_t g_tenant_mutex = PTHREAD_MUTEX_INITIALIZER;


int dynamic_policy_set_tenant_policy(uint32_t tenant_id, const tenant_policy_t *policy) {
    if (!policy || tenant_id >= MAX_TENANTS) return -1;

    pthread_mutex_lock(&g_tenant_mutex);
    memcpy(&g_tenant_policies[tenant_id], policy, sizeof(tenant_policy_t));
    g_tenant_policies[tenant_id].last_updated = time(NULL);
    pthread_mutex_unlock(&g_tenant_mutex);

    fprintf(stderr, "[DYNAMIC_POLICY] Updated tenant policy: tenant_id=%u\n", tenant_id);
    return 0;
}


int dynamic_policy_get_tenant_policy(uint32_t tenant_id, tenant_policy_t *policy) {
    if (!policy || tenant_id >= MAX_TENANTS) return -1;

    pthread_mutex_lock(&g_tenant_mutex);
    memcpy(policy, &g_tenant_policies[tenant_id], sizeof(tenant_policy_t));
    pthread_mutex_unlock(&g_tenant_mutex);

    return 0;
}


int dynamic_policy_delete_tenant_policy(uint32_t tenant_id) {
    if (tenant_id >= MAX_TENANTS) return -1;

    pthread_mutex_lock(&g_tenant_mutex);
    memset(&g_tenant_policies[tenant_id], 0, sizeof(tenant_policy_t));
    pthread_mutex_unlock(&g_tenant_mutex);

    fprintf(stderr, "[DYNAMIC_POLICY] Removed tenant policy: tenant_id=%u\n", tenant_id);
    return 0;
}


bool dynamic_policy_check_tenant_limit(uint32_t tenant_id,
                                        enum resource_type resource,
                                        uint32_t current_usage,
                                        uint32_t requested_amount) {
    if (tenant_id >= MAX_TENANTS) return false;

    tenant_policy_t policy;
    if (dynamic_policy_get_tenant_policy(tenant_id, &policy) != 0) {
        fprintf(stderr, "[DYNAMIC_POLICY] Failed to retrieve policy for tenant %d\n", tenant_id);
        return false;
    }

    resource_limit_t limit;
    const char *resource_name;
    switch (resource) {
        case RESOURCE_QP:
            limit = policy.policy.qp_policy.limit;
            resource_name = "QP";
            break;
        case RESOURCE_MR:
            limit = policy.policy.mr_policy.limit;
            resource_name = "MR";
            break;
        case RESOURCE_CQ:
            limit = policy.policy.cq_policy.limit;
            resource_name = "CQ";
            break;
        case RESOURCE_PD:
            limit = policy.policy.pd_policy.limit;
            resource_name = "PD";
            break;
        case RESOURCE_MEMORY:
            limit = policy.policy.memory_policy.limit;
            resource_name = "Memory";
            break;
        default:
            return false;
    }

    fprintf(stderr, "[DYNAMIC_POLICY] Tenant %d %s check: current=%u, request=%u, limit=%u\n",
            tenant_id, resource_name, current_usage, requested_amount, limit.max_per_process);

    if (current_usage + requested_amount > limit.max_per_process) {
        fprintf(stderr, "[DYNAMIC_POLICY] Tenant %d exceeded %s resource limit\n", tenant_id, resource_name);
        return true;
    }

    fprintf(stderr, "[DYNAMIC_POLICY] Tenant %d %s check passed\n", tenant_id, resource_name);
    return false;
}


int dynamic_policy_get_all_tenant_policies(tenant_policy_t *policies, int max_count) {
    if (!policies || max_count <= 0) return -1;

    pthread_mutex_lock(&g_tenant_mutex);

    int count = 0;
    for (int i = 0; i < MAX_TENANTS && count < max_count; i++) {
        if (g_tenant_policies[i].tenant_id != 0) {
            memcpy(&policies[count], &g_tenant_policies[i], sizeof(tenant_policy_t));
            count++;
        }
    }

    pthread_mutex_unlock(&g_tenant_mutex);

    return count;
}


int dynamic_policy_enable_rule(enum resource_type resource, bool enable) {
    pthread_mutex_lock(&g_policy_mutex);

    switch (resource) {
        case RESOURCE_QP:
            g_policy_config.qp_policy.enabled = enable;
            break;
        case RESOURCE_MR:
            g_policy_config.mr_policy.enabled = enable;
            break;
        case RESOURCE_CQ:
            g_policy_config.cq_policy.enabled = enable;
            break;
        case RESOURCE_PD:
            g_policy_config.pd_policy.enabled = enable;
            break;
        case RESOURCE_MEMORY:
            g_policy_config.memory_policy.enabled = enable;
            break;
        default:
            pthread_mutex_unlock(&g_policy_mutex);
            return -1;
    }

    pthread_mutex_unlock(&g_policy_mutex);

    fprintf(stderr, "[DYNAMIC_POLICY] %s resource policy rules\n", enable ? "enabled" : "disabled");
    return 0;
}


int dynamic_policy_set_default(void) {
    pthread_mutex_lock(&g_policy_mutex);
    set_default_config(&g_policy_config);
    pthread_mutex_unlock(&g_policy_mutex);

    fprintf(stderr, "[DYNAMIC_POLICY] Restored default policy configuration\n");
    return 0;
}
