// SPDX-License-Identifier: GPL-2.0
/*
 * 增强型RDMA监控eBPF程序
 * 功能：
 * 1. 细粒度资源监控（QP/MR/CQ/PD）
 * 2. 事件过滤机制
 * 3. 性能统计（延迟、吞吐量）
 * 4. 租户识别支持
 */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <linux/stddef.h>
#include <linux/types.h>

// 最大支持的租户数
#define MAX_TENANTS 64
#define MAX_QP_TYPES 4  // RC, UC, UD, XRC

// QP类型枚举
enum qp_type {
    QP_TYPE_RC = 0,  // Reliable Connection
    QP_TYPE_UC = 1,  // Unreliable Connection
    QP_TYPE_UD = 2,  // Unreliable Datagram
    QP_TYPE_XRC = 3, // Extended Reliable Connection
};

// 增强的资源使用情况结构
typedef struct {
    int qp_count;
    int mr_count;
    int cq_count;
    int pd_count;
    __u64 memory_used;
    __u64 total_qp_creates;    // 总创建次数统计
    __u64 total_qp_destroys;   // 总销毁次数统计
    __u64 total_mr_regs;       // 总注册次数统计
    __u64 total_mr_deregs;     // 总注销次数统计
} resource_usage_t;

// 性能统计结构
typedef struct {
    __u64 create_qp_lat_total;  // QP创建延迟总和(ns)
    __u64 reg_mr_lat_total;     // MR注册延迟总和(ns)
    __u64 create_qp_count;      // QP创建计数
    __u64 reg_mr_count;         // MR注册计数
} perf_stats_t;

// 租户资源结构
typedef struct {
    __u32 tenant_id;
    resource_usage_t usage;
    perf_stats_t perf;
} tenant_resource_t;

// 进程到租户的映射
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);   // PID
    __type(value, __u32); // tenant_id
} pid_to_tenant SEC(".maps");

// 存储每个进程的资源使用情况
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);  // PID
    __type(value, resource_usage_t);
} process_resources SEC(".maps");

// 存储全局资源使用情况
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, resource_usage_t);
} global_resources SEC(".maps");

// 存储每租户资源使用情况
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_TENANTS);
    __type(key, __u32);  // tenant_id
    __type(value, tenant_resource_t);
} tenant_resources SEC(".maps");

// 存储每QP类型的计数
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_QP_TYPES);
    __type(key, __u32);  // qp_type
    __type(value, __u64); // count
} qp_type_stats SEC(".maps");

// 性能统计
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, perf_stats_t);
} perf_stats SEC(".maps");

// 事件过滤配置
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32); // 过滤标志: bit0=enable_filter, bit1=track_perf
} filter_config SEC(".maps");

// 跟踪QP创建的开始时间（用于延迟计算）
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);  // PID
    __type(value, __u64); // start_time_ns
} qp_create_start SEC(".maps");

// 跟踪MR注册的开始时间
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);  // PID
    __type(value, __u64); // start_time_ns
} mr_reg_start SEC(".maps");

// 辅助函数：检查是否启用性能跟踪
static bool is_perf_tracking_enabled(void) {
    __u32 key = 0;
    __u32 *config = bpf_map_lookup_elem(&filter_config, &key);
    if (config && (*config & 0x2)) {
        return true;
    }
    return false;
}

// 辅助函数：获取或初始化进程资源
static resource_usage_t *get_or_init_process_resources(__u32 pid) {
    resource_usage_t *usage = bpf_map_lookup_elem(&process_resources, &pid);
    if (!usage) {
        resource_usage_t initial_value = {};
        bpf_map_update_elem(&process_resources, &pid, &initial_value, BPF_ANY);
        usage = bpf_map_lookup_elem(&process_resources, &pid);
    }
    return usage;
}

// 辅助函数：获取或初始化全局资源
static resource_usage_t *get_or_init_global_resources(void) {
    __u32 key = 0;
    resource_usage_t *usage = bpf_map_lookup_elem(&global_resources, &key);
    if (!usage) {
        resource_usage_t initial_value = {};
        bpf_map_update_elem(&global_resources, &key, &initial_value, BPF_ANY);
        usage = bpf_map_lookup_elem(&global_resources, &key);
    }
    return usage;
}

// 辅助函数：获取或初始化租户资源
static tenant_resource_t *get_or_init_tenant_resources(__u32 tenant_id) {
    tenant_resource_t *tenant = bpf_map_lookup_elem(&tenant_resources, &tenant_id);
    if (!tenant) {
        tenant_resource_t initial_value = {};
        initial_value.tenant_id = tenant_id;
        bpf_map_update_elem(&tenant_resources, &tenant_id, &initial_value, BPF_ANY);
        tenant = bpf_map_lookup_elem(&tenant_resources, &tenant_id);
    }
    return tenant;
}

// 辅助函数：获取进程的租户ID
static __u32 get_tenant_id(__u32 pid) {
    __u32 *tenant_id = bpf_map_lookup_elem(&pid_to_tenant, &pid);
    if (tenant_id) {
        return *tenant_id;
    }
    return 0; // 默认租户0
}

// 辅助函数：更新QP类型统计
static void update_qp_type_stats(enum qp_type type) {
    __u32 key = type;
    __u64 *count = bpf_map_lookup_elem(&qp_type_stats, &key);
    if (count) {
        __sync_fetch_and_add(count, 1);
    }
}

// Kprobe: 跟踪QP创建的入口点（记录开始时间）
SEC("kprobe/ib_uverbs_create_qp")
int kprobe_create_qp_entry(struct pt_regs *ctx)
{
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    
    // 如果启用性能跟踪，记录开始时间
    if (is_perf_tracking_enabled()) {
        __u64 ts = bpf_ktime_get_ns();
        bpf_map_update_elem(&qp_create_start, &pid, &ts, BPF_ANY);
    }
    
    return 0;
}

// Kretprobe: 跟踪QP创建的返回点
SEC("kretprobe/ib_uverbs_create_qp")
int kretprobe_create_qp_return(struct pt_regs *ctx)
{
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    int ret = PT_REGS_RC(ctx);
    
    // 如果创建失败，不更新计数
    if (ret < 0) {
        bpf_map_delete_elem(&qp_create_start, &pid);
        return 0;
    }
    
    // 更新进程级QP计数
    resource_usage_t *proc_usage = get_or_init_process_resources(pid);
    if (proc_usage) {
        proc_usage->qp_count++;
        proc_usage->total_qp_creates++;
    }
    
    // 更新全局QP计数
    resource_usage_t *global_usage = get_or_init_global_resources();
    if (global_usage) {
        global_usage->qp_count++;
        global_usage->total_qp_creates++;
    }
    
    // 更新租户级资源
    __u32 tenant_id = get_tenant_id(pid);
    if (tenant_id > 0) {
        tenant_resource_t *tenant = get_or_init_tenant_resources(tenant_id);
        if (tenant) {
            tenant->usage.qp_count++;
            tenant->usage.total_qp_creates++;
        }
    }
    
    // 更新性能统计
    if (is_perf_tracking_enabled()) {
        __u64 *start_ts = bpf_map_lookup_elem(&qp_create_start, &pid);
        if (start_ts) {
            __u64 duration = bpf_ktime_get_ns() - *start_ts;
            __u32 key = 0;
            perf_stats_t *stats = bpf_map_lookup_elem(&perf_stats, &key);
            if (stats) {
                __sync_fetch_and_add(&stats->create_qp_lat_total, duration);
                __sync_fetch_and_add(&stats->create_qp_count, 1);
            }
            bpf_map_delete_elem(&qp_create_start, &pid);
        }
    }
    
    return 0;
}

// Kprobe: 跟踪QP销毁
SEC("kprobe/ib_uverbs_destroy_qp")
int kprobe_destroy_qp(struct pt_regs *ctx)
{
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    
    // 更新进程级QP计数
    resource_usage_t *proc_usage = get_or_init_process_resources(pid);
    if (proc_usage && proc_usage->qp_count > 0) {
        proc_usage->qp_count--;
        proc_usage->total_qp_destroys++;
    }
    
    // 更新全局QP计数
    resource_usage_t *global_usage = get_or_init_global_resources();
    if (global_usage && global_usage->qp_count > 0) {
        global_usage->qp_count--;
        global_usage->total_qp_destroys++;
    }
    
    // 更新租户级资源
    __u32 tenant_id = get_tenant_id(pid);
    if (tenant_id > 0) {
        tenant_resource_t *tenant = get_or_init_tenant_resources(tenant_id);
        if (tenant && tenant->usage.qp_count > 0) {
            tenant->usage.qp_count--;
            tenant->usage.total_qp_destroys++;
        }
    }
    
    return 0;
}

// Kprobe: 跟踪MR注册入口
SEC("kprobe/ib_uverbs_reg_mr")
int kprobe_reg_mr_entry(struct pt_regs *ctx)
{
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    
    if (is_perf_tracking_enabled()) {
        __u64 ts = bpf_ktime_get_ns();
        bpf_map_update_elem(&mr_reg_start, &pid, &ts, BPF_ANY);
    }
    
    return 0;
}

// Kretprobe: 跟踪MR注册返回
SEC("kretprobe/ib_uverbs_reg_mr")
int kretprobe_reg_mr_return(struct pt_regs *ctx)
{
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    int ret = PT_REGS_RC(ctx);
    
    if (ret < 0) {
        bpf_map_delete_elem(&mr_reg_start, &pid);
        return 0;
    }
    
    // 更新进程级资源
    resource_usage_t *proc_usage = get_or_init_process_resources(pid);
    if (proc_usage) {
        proc_usage->mr_count++;
        proc_usage->total_mr_regs++;
    }
    
    // 更新全局资源
    resource_usage_t *global_usage = get_or_init_global_resources();
    if (global_usage) {
        global_usage->mr_count++;
        global_usage->total_mr_regs++;
    }
    
    // 更新租户级资源
    __u32 tenant_id = get_tenant_id(pid);
    if (tenant_id > 0) {
        tenant_resource_t *tenant = get_or_init_tenant_resources(tenant_id);
        if (tenant) {
            tenant->usage.mr_count++;
            tenant->usage.total_mr_regs++;
        }
    }
    
    // 更新性能统计
    if (is_perf_tracking_enabled()) {
        __u64 *start_ts = bpf_map_lookup_elem(&mr_reg_start, &pid);
        if (start_ts) {
            __u64 duration = bpf_ktime_get_ns() - *start_ts;
            __u32 key = 0;
            perf_stats_t *stats = bpf_map_lookup_elem(&perf_stats, &key);
            if (stats) {
                __sync_fetch_and_add(&stats->reg_mr_lat_total, duration);
                __sync_fetch_and_add(&stats->reg_mr_count, 1);
            }
            bpf_map_delete_elem(&mr_reg_start, &pid);
        }
    }
    
    return 0;
}

// Kprobe: 跟踪MR注销
SEC("kprobe/ib_uverbs_dereg_mr")
int kprobe_dereg_mr(struct pt_regs *ctx)
{
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    
    // 更新进程级资源
    resource_usage_t *proc_usage = get_or_init_process_resources(pid);
    if (proc_usage && proc_usage->mr_count > 0) {
        proc_usage->mr_count--;
        proc_usage->total_mr_deregs++;
    }
    
    // 更新全局资源
    resource_usage_t *global_usage = get_or_init_global_resources();
    if (global_usage && global_usage->mr_count > 0) {
        global_usage->mr_count--;
        global_usage->total_mr_deregs++;
    }
    
    // 更新租户级资源
    __u32 tenant_id = get_tenant_id(pid);
    if (tenant_id > 0) {
        tenant_resource_t *tenant = get_or_init_tenant_resources(tenant_id);
        if (tenant && tenant->usage.mr_count > 0) {
            tenant->usage.mr_count--;
            tenant->usage.total_mr_deregs++;
        }
    }
    
    return 0;
}

// Kprobe: 跟踪CQ创建
SEC("kprobe/ib_uverbs_create_cq")
int kprobe_create_cq(struct pt_regs *ctx)
{
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    
    resource_usage_t *proc_usage = get_or_init_process_resources(pid);
    if (proc_usage) {
        proc_usage->cq_count++;
    }
    
    resource_usage_t *global_usage = get_or_init_global_resources();
    if (global_usage) {
        global_usage->cq_count++;
    }
    
    return 0;
}

// Kprobe: 跟踪CQ销毁
SEC("kprobe/ib_uverbs_destroy_cq")
int kprobe_destroy_cq(struct pt_regs *ctx)
{
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    
    resource_usage_t *proc_usage = get_or_init_process_resources(pid);
    if (proc_usage && proc_usage->cq_count > 0) {
        proc_usage->cq_count--;
    }
    
    resource_usage_t *global_usage = get_or_init_global_resources();
    if (global_usage && global_usage->cq_count > 0) {
        global_usage->cq_count--;
    }
    
    return 0;
}

// Kprobe: 跟踪PD分配
SEC("kprobe/ib_uverbs_alloc_pd")
int kprobe_alloc_pd(struct pt_regs *ctx)
{
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    
    resource_usage_t *proc_usage = get_or_init_process_resources(pid);
    if (proc_usage) {
        proc_usage->pd_count++;
    }
    
    resource_usage_t *global_usage = get_or_init_global_resources();
    if (global_usage) {
        global_usage->pd_count++;
    }
    
    return 0;
}

// Kprobe: 跟踪PD释放
SEC("kprobe/ib_uverbs_dealloc_pd")
int kprobe_dealloc_pd(struct pt_regs *ctx)
{
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    
    resource_usage_t *proc_usage = get_or_init_process_resources(pid);
    if (proc_usage && proc_usage->pd_count > 0) {
        proc_usage->pd_count--;
    }
    
    resource_usage_t *global_usage = get_or_init_global_resources();
    if (global_usage && global_usage->pd_count > 0) {
        global_usage->pd_count--;
    }
    
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
