#include <stdio.h>
#include <stdint.h>
#include "mtrdma_binding.h"

int main(void) {
    uint32_t tenant = 0;
    if (!mtrdma_binding_mode_enabled()) {
        fprintf(stderr, "MTRDMA_IDENTITY_BINDING is not enabled\n");
        return 2;
    }
    if (mtrdma_binding_current_tenant(&tenant) != 0) {
        fprintf(stderr, "REGISTRATION_FAILED\n");
        return 1;
    }
    printf("BOUND_TENANT=%u\n", tenant);
    return 0;
}
