/* mrlen_worker.c — multi-process shared-ledger MR registration worker.
 * Registers N MRs of SZ bytes under the tenant ledger, verifies all succeed,
 * writes one CSV line. Used at 1/8/32 concurrent processes (n=3 each). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <infiniband/verbs.h>

int main(int argc, char **argv) {
    if (argc < 4) { fprintf(stderr, "usage: %s id nmr szbytes\n", argv[0]); return 2; }
    int id = atoi(argv[1]), nmr = atoi(argv[2]);
    size_t sz = (size_t)strtoul(argv[3], NULL, 10);
    struct ibv_device **dl = ibv_get_device_list(NULL);
    if (!dl) return 3;
    struct ibv_context *ctx = ibv_open_device(dl[0]);
    if (!ctx) return 4;
    struct ibv_pd *pd = ibv_alloc_pd(ctx);
    if (!pd) return 5;
    long ok = 0;
    for (int i = 0; i < nmr; i++) {
        void *p = aligned_alloc(4096, sz);
        if (!p) break;
        memset(p, 1, sz);
        struct ibv_mr *m = ibv_reg_mr(pd, p, sz, IBV_ACCESS_LOCAL_WRITE);
        if (m) { ok++; ibv_dereg_mr(m); }
        free(p);
    }
    printf("worker,%d,%ld,%ld\n", id, ok, (long)nmr);
    ibv_dealloc_pd(pd);
    ibv_close_device(ctx);
    ibv_free_device_list(dl);
    return ok == nmr ? 0 : 1;
}
