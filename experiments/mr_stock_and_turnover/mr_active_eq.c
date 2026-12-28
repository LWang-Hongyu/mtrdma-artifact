#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>
#include <infiniband/verbs.h>

static double now_s(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec * 1e-9;
}

int main(int argc, char **argv) {
    const char *dev = argc > 1 ? argv[1] : "mlx5_2";
    int n_mr = argc > 2 ? atoi(argv[2]) : 1024;
    int sz = argc > 3 ? atoi(argv[3]) : 64;
    double dur = argc > 4 ? atof(argv[4]) : 10.0;
    int mode = argc > 5 ? atoi(argv[5]) : 0; /* 0=sep 4K pages, 2=shared 64K buf */
    int gid_idx = 3;

    int nd = 0;
    struct ibv_device **l = ibv_get_device_list(&nd);
    struct ibv_device *tg = NULL;
    for (int i = 0; i < nd; i++) {
        if (!strcmp(ibv_get_device_name(l[i]), dev)) { tg = l[i]; break; }
    }
    if (!tg) { fprintf(stderr, "dev %s not found\n", dev); return 2; }
    struct ibv_context *ctx = ibv_open_device(tg);
    ibv_free_device_list(l);
    if (!ctx) return 2;
    struct ibv_pd *pd = ibv_alloc_pd(ctx);
    if (!pd) return 2;
    union ibv_gid gid;
    if (ibv_query_gid(ctx, 1, gid_idx, &gid)) return 2;
    struct ibv_cq *cq = ibv_create_cq(ctx, 256, NULL, NULL, 0);
    struct ibv_qp_init_attr qa = {0};
    qa.send_cq = cq; qa.recv_cq = cq; qa.qp_type = IBV_QPT_RC;
    qa.cap.max_send_wr = 64; qa.cap.max_recv_wr = 4;
    qa.cap.max_send_sge = 1; qa.cap.max_recv_sge = 1;
    struct ibv_qp *qp = ibv_create_qp(pd, &qa);
    if (!qp) return 3;

    struct ibv_qp_attr a = {0};
    a.qp_state = IBV_QPS_INIT; a.pkey_index = 0; a.port_num = 1;
    a.qp_access_flags = IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_WRITE | IBV_ACCESS_REMOTE_READ;
    if (ibv_modify_qp(qp, &a, IBV_QP_STATE|IBV_QP_PKEY_INDEX|IBV_QP_PORT|IBV_QP_ACCESS_FLAGS)) return 3;
    memset(&a, 0, sizeof(a));
    a.qp_state = IBV_QPS_RTR; a.path_mtu = IBV_MTU_1024; a.dest_qp_num = qp->qp_num;
    a.rq_psn = 0; a.max_dest_rd_atomic = 1; a.min_rnr_timer = 12;
    a.ah_attr.port_num = 1; a.ah_attr.is_global = 1;
    a.ah_attr.grh.dgid = gid; a.ah_attr.grh.sgid_index = gid_idx; a.ah_attr.grh.hop_limit = 64;
    if (ibv_modify_qp(qp, &a, IBV_QP_STATE|IBV_QP_AV|IBV_QP_PATH_MTU|IBV_QP_DEST_QPN|IBV_QP_RQ_PSN|IBV_QP_MAX_DEST_RD_ATOMIC|IBV_QP_MIN_RNR_TIMER)) return 4;
    memset(&a, 0, sizeof(a));
    a.qp_state = IBV_QPS_RTS; a.timeout = 14; a.retry_cnt = 7; a.rnr_retry = 7;
    a.sq_psn = 0; a.max_rd_atomic = 1;
    if (ibv_modify_qp(qp, &a, IBV_QP_STATE|IBV_QP_TIMEOUT|IBV_QP_RETRY_CNT|IBV_QP_RNR_RETRY|IBV_QP_SQ_PSN|IBV_QP_MAX_QP_RD_ATOMIC)) return 5;

    void *shared = NULL;
    size_t shared_sz = (size_t)n_mr * (size_t)sz;
    if (shared_sz < 65536) shared_sz = 65536;
    if (mode == 2) {
        if (posix_memalign(&shared, 4096, shared_sz)) return 6;
        memset(shared, 0x5A, shared_sz);
    }

    void **bufs = calloc(n_mr, sizeof(void*));
    struct ibv_mr **mrs = calloc(n_mr, sizeof(struct ibv_mr*));
    int ok = 0, fail = 0;
    for (int i = 0; i < n_mr; i++) {
        if (mode == 2) {
            bufs[i] = (char*)shared + ((size_t)i * (size_t)sz) % shared_sz;
        } else {
            size_t alloc_sz = (size_t)sz < 4096 ? 4096 : (size_t)sz;
            if (posix_memalign(&bufs[i], 4096, alloc_sz)) bufs[i] = calloc(1, alloc_sz);
            memset(bufs[i], i & 0xff, alloc_sz);
        }
        struct ibv_mr *m = ibv_reg_mr(pd, bufs[i], (size_t)sz, IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_WRITE);
        if (m) mrs[ok++] = m; else fail++;
    }
    fprintf(stderr, "G1_READY ok=%d fail=%d mode=%d n_mr=%d sz=%d\n", ok, fail, mode, n_mr, sz);
    fflush(stderr);
    if (ok == 0) return 7;

    double t0 = now_s();
    long long sent = 0;
    int idx = 0, inflight = 0;
    struct ibv_wc wc[32];
    while (now_s() - t0 < dur) {
        while (inflight < 32) {
            void *b = bufs[idx];
            struct ibv_sge sge = { (uintptr_t)b, (uint32_t)sz, mrs[idx]->lkey };
            struct ibv_send_wr wr = {0}, *bad = NULL;
            wr.wr_id = sent; wr.sg_list = &sge; wr.num_sge = 1;
            wr.opcode = IBV_WR_RDMA_WRITE;
            wr.wr.rdma.remote_addr = (uintptr_t)b;
            wr.wr.rdma.rkey = mrs[idx]->rkey;
            if ((sent & 7) == 0) wr.send_flags = IBV_SEND_SIGNALED;
            if (ibv_post_send(qp, &wr, &bad) != 0) break;
            sent++; inflight++; idx = (idx + 1) % ok;
        }
        int nc = ibv_poll_cq(cq, 32, wc);
        for (int c = 0; c < nc; c++) {
            if (wc[c].status != IBV_WC_SUCCESS) {
                fprintf(stderr, "G1_WC_ERR status=%d\n", wc[c].status);
                goto done;
            }
            inflight -= 8;
            if (inflight < 0) inflight = 0;
        }
    }
done:;
    double el = now_s() - t0;
    fprintf(stderr, "G1_DONE ok=%d fail=%d sent=%lld rate=%.1f el=%.2f mode=%d\n", ok, fail, sent, sent/el, el, mode);
    for (int i = 0; i < ok; i++) ibv_dereg_mr(mrs[i]);
    if (mode == 2) free(shared);
    else for (int i = 0; i < n_mr; i++) free(bufs[i]);
    free(bufs); free(mrs);
    ibv_destroy_qp(qp); ibv_destroy_cq(cq); ibv_dealloc_pd(pd); ibv_close_device(ctx);
    return fail > 0 ? 8 : 0;
}
