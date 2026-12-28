/* dlsym_hook_v4.c — 修复 v3 自递归与库内 dlopen 句柄回环问题
 * 1) 初始化与 !hook_ready 直通路径均使用 dlvsym(RTLD_NEXT, "dlsym", "GLIBC_2.2.5")
 * 2) 显式包含 <stdint.h> 提供 intptr_t
 * 3) 若调用方来自 librdma_intercept.so 自身（dladdr 判定），直通真实符号，避免 wrapper 递归自身
 * 4) 仅对外部调用方（如 bRPC）的普通 dlopen 句柄 ((intptr_t)handle > 0) 的 ibv_* 查找重定向至 RTLD_DEFAULT
 * 5) 不导出 dlvsym
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <string.h>

static void *(*real_dlsym_fn)(void *, const char *) = NULL;
static volatile int hook_ready = 0;

__attribute__((constructor(101)))
static void dlsym_hook_init(void) {
    real_dlsym_fn = (void *(*)(void *, const char *))
        dlvsym(RTLD_NEXT, "dlsym", "GLIBC_2.2.5");
    __sync_synchronize();
    hook_ready = 1;
}

void *dlsym(void *handle, const char *symbol) {
    if (!hook_ready || !real_dlsym_fn) {
        void *(*libc_dlsym)(void *, const char *) =
            (void *(*)(void *, const char *))dlvsym(RTLD_NEXT, "dlsym", "GLIBC_2.2.5");
        return libc_dlsym ? libc_dlsym(handle, symbol) : NULL;
    }

    void *result = real_dlsym_fn(handle, symbol);

    if (result != NULL && symbol && strncmp(symbol, "ibv_", 4) == 0
        && (intptr_t)handle > 0) {
        Dl_info info;
        if (dladdr(__builtin_return_address(0), &info) && info.dli_fname
            && strstr(info.dli_fname, "librdma_intercept.so") != NULL) {
            return result;
        }
        void *wrap = real_dlsym_fn(RTLD_DEFAULT, symbol);
        if (wrap != NULL && wrap != result) {
            return wrap;
        }
    }
    return result;
}
