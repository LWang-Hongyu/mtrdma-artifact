cmake_minimum_required(VERSION 3.10)
project(mtrdma VERSION 1.0.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# Compiler flags
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall -Wextra -fPIC -DNO_DEBUG")
set(CMAKE_C_FLAGS_DEBUG "${CMAKE_C_FLAGS_DEBUG} -g -O0 -DDEBUG")
set(CMAKE_C_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE} -O2 -DNDEBUG")

option(MTRDMA_FAULT_INJECTION "Enable test-only lifecycle fault windows" OFF)
if(MTRDMA_FAULT_INJECTION)
    add_compile_definitions(MTRDMA_FAULT_INJECTION=1)
endif()

# Linker flags (disallow undefined symbols)
set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -Wl,--no-undefined")

# Symbol version script
set(RDMA_INTERCEPT_VERSION_SCRIPT ${CMAKE_SOURCE_DIR}/src/rdma_intercept.map)

# Dependencies
find_package(Threads REQUIRED)

# Include directories
include_directories(
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/src
    /usr/include/infiniband
    /usr/include/bpf
)

# Library directories
link_directories(/usr/lib/x86_64-linux-gnu)

# Interposer sources
set(INTERCEPT_SOURCES
    src/intercept_core.c
    src/rdma_hooks_tenant.c
    src/logger.c
    src/config.c
    src/performance_optimizer.c
    src/shm/shared_memory.c
    src/shm/shared_memory_tenant.c
    src/ebpf/ebpf_monitor_shm.c
    src/ebpf/ebpf_enhanced_monitor.c
    src/dynamic_policy_manager.c
)





# Shared-memory telemetry collector
add_executable(collector_server_shm src/collector_server_shm.c)
target_link_libraries(collector_server_shm 
    shared_memory
    tenant_shared_memory
    ebpf_monitor_shm
    ${CMAKE_THREAD_LIBS_INIT}
    bpf
    elf
    z
    rt
)

# Primary RDMA control-plane interposer library
add_library(rdma_intercept SHARED ${INTERCEPT_SOURCES})
target_link_libraries(rdma_intercept 
    ibverbs
    rdmacm
    ${CMAKE_THREAD_LIBS_INIT}
    dl
    ebpf_monitor_shm
    ebpf_enhanced_monitor
    shared_memory
    tenant_shared_memory
    dynamic_policy_manager
    performance_optimizer
    bpf
    elf
    z
)
set_target_properties(rdma_intercept PROPERTIES LINK_FLAGS "-Wl,--version-script=${RDMA_INTERCEPT_VERSION_SCRIPT}")

# Dynamic policy library
add_library(dynamic_policy_manager STATIC src/dynamic_policy_manager.c)
target_link_libraries(dynamic_policy_manager 
    shared_memory
    Threads::Threads
    rt
)

# Performance optimizer helper library
add_library(performance_optimizer STATIC src/performance_optimizer.c)
target_link_libraries(performance_optimizer 
    shared_memory
    Threads::Threads
    rt
)

# Host tenant management daemon
add_executable(tenant_manager_daemon
    src/tenant_manager_daemon.c
    src/rdma_reconcile.c
)
target_link_libraries(tenant_manager_daemon 
    tenant_shared_memory
    Threads::Threads
    rt
)

# Tenant management CLI client
add_executable(tenant_manager_client src/tenant_manager_client.c)
target_link_libraries(tenant_manager_client 
    Threads::Threads
    rt
)

add_executable(mtrdmactl src/tenant_manager_client.c)
target_link_libraries(mtrdmactl
    Threads::Threads
    rt
)

# Shared-memory base library
add_library(shared_memory STATIC src/shm/shared_memory.c)
target_link_libraries(shared_memory 
    Threads::Threads
    rt
)

# Tenant shared-memory ledger library
add_library(tenant_shared_memory STATIC
    src/shm/shared_memory_tenant.c
    src/mtrdma_binding.c
)
target_link_libraries(tenant_shared_memory 
    shared_memory
    Threads::Threads
    rt
)

add_executable(tenant_manager src/tenant_manager.c)
target_link_libraries(tenant_manager
    tenant_shared_memory
    dynamic_policy_manager
    Threads::Threads
    rt
)

add_executable(mtrdma_binding_probe src/mtrdma_binding_probe.c)
target_link_libraries(mtrdma_binding_probe
    tenant_shared_memory
    Threads::Threads
    rt
)

# eBPF shared-memory telemetry helper library
add_library(ebpf_monitor_shm STATIC src/ebpf/ebpf_monitor_shm.c)
target_link_libraries(ebpf_monitor_shm 
    shared_memory
    bpf
    elf
    z
)

# Enhanced eBPF telemetry helper library
add_library(ebpf_enhanced_monitor STATIC src/ebpf/ebpf_enhanced_monitor.c)
target_link_libraries(ebpf_enhanced_monitor 
    shared_memory
    bpf
    elf
    z
    rt
)

# add_executable(ebpf_monitor_shm_exe src/ebpf/ebpf_monitor_shm_main.c)
# target_link_libraries(ebpf_monitor_shm_exe 
#     ebpf_monitor_shm
#     shared_memory
#     bpf
#     elf
#     z
#     rt
# )



# Install rules
install(TARGETS rdma_intercept
    LIBRARY DESTINATION lib
)

install(FILES 
    include/rdma_intercept.h
    DESTINATION include
)

install(PROGRAMS
    scripts/run_with_intercept.sh
    DESTINATION bin
)

add_library(dlsym_hook SHARED src/dlsym_hook_v4.c)
target_link_libraries(dlsym_hook dl)
