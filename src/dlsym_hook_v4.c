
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
