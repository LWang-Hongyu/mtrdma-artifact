#ifndef DYNAMIC_POLICY_H
#define DYNAMIC_POLICY_H

#include <stdint.h>
#include <stdbool.h>
#include <time.h>


enum policy_type {
    POLICY_TYPE_STATIC = 0,
    POLICY_TYPE_DYNAMIC = 1,
    POLICY_TYPE_ADAPTIVE = 2,
};


enum resource_type {
    RESOURCE_QP = 0,      // Queue Pair
    RESOURCE_MR = 1,      // Memory Region
    RESOURCE_CQ = 2,      // Completion Queue
    RESOURCE_PD = 3,      // Protection Domain
    RESOURCE_MEMORY = 4,  // Memory
};


typedef struct {
    uint32_t max_per_process;
    uint32_t max_global;
    uint64_t max_memory;
} resource_limit_t;


typedef struct {
    uint32_t rule_id;
    enum policy_type type;
    enum resource_type resource;
    resource_limit_t limit;
    uint32_t priority;
    time_t created_at;
    time_t expires_at;
    bool enabled;
} policy_rule_t;


typedef struct {
    policy_rule_t qp_policy;
    policy_rule_t mr_policy;
    policy_rule_t cq_policy;
    policy_rule_t pd_policy;
    policy_rule_t memory_policy;


    bool auto_adjust;
    uint32_t adjust_interval;
    float high_watermark;
    float low_watermark;
} dynamic_policy_config_t;


typedef struct {
    uint32_t tenant_id;
    char tenant_name[64];
    dynamic_policy_config_t policy;
    time_t last_updated;
} tenant_policy_t;


int dynamic_policy_init(void);


void dynamic_policy_cleanup(void);


int dynamic_policy_load_config(const char *config_path);


int dynamic_policy_save_config(const char *config_path);


int dynamic_policy_set_limit(enum resource_type resource, const resource_limit_t *limit);


int dynamic_policy_get_limit(enum resource_type resource, resource_limit_t *limit);


int dynamic_policy_set_tenant_policy(uint32_t tenant_id, const tenant_policy_t *policy);


int dynamic_policy_get_tenant_policy(uint32_t tenant_id, tenant_policy_t *policy);


int dynamic_policy_delete_tenant_policy(uint32_t tenant_id);


int dynamic_policy_enable_rule(enum resource_type resource, bool enable);


bool dynamic_policy_check_limit(enum resource_type resource,
                                 uint32_t current_usage,
                                 uint32_t requested_amount);


bool dynamic_policy_check_tenant_limit(uint32_t tenant_id,
                                        enum resource_type resource,
                                        uint32_t current_usage,
                                        uint32_t requested_amount);


int dynamic_policy_update(const dynamic_policy_config_t *config);


int dynamic_policy_get_config(dynamic_policy_config_t *config);


int dynamic_policy_set_auto_adjust(bool enable,
                                    uint32_t interval,
                                    float high_watermark,
                                    float low_watermark);


int dynamic_policy_adjust(void);


int dynamic_policy_get_all_tenant_policies(tenant_policy_t *policies, int max_count);


int dynamic_policy_set_default(void);


void dynamic_policy_print_config(void);

#endif // DYNAMIC_POLICY_H
