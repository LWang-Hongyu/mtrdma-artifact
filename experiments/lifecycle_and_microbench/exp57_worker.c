/* exp57_worker.c - single-tenant QP churn worker per paper section 5.7.
 * Continuously creates and destroys one RC QP for DURATION seconds,
 * recording every creation latency. Per-tenant CSV output.
 * Usage: exp57_worker --id=I --dur=10 --dev=mlx5_2 --out=file.csv
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <getopt.h>
#include <time.h>
#include <infiniband/verbs.h>

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

static int cmp_d(const void *a, const void *b) {
    double da = *(const double *)a, db = *(const double *)b;
    return (da > db) - (da < db);
}

int main(int argc, char **argv) {
    int id = 0, dur = 10;
    const char *devname = "mlx5_2";
    const char *out = "exp57_worker.csv";
    static struct option lo[] = {
        {"id", required_argument, 0, 'i'},
        {"dur", required_argument, 0, 'd'},
        {"dev", required_argument, 0, 'e'},
        {"out", required_argument, 0, 'o'},
        {0, 0, 0, 0}
    };
    int opt;
    while ((opt = getopt_long(argc, argv, "i:d:e:o:", lo, NULL)) != -1) {
        switch (opt) {
        case 'i': id = atoi(optarg); break;
        case 'd': dur = atoi(optarg); break;
        case 'e': devname = optarg; break;
        case 'o': out = optarg; break;
        default: return 2;
        }
    }

    struct ibv_device **dl = ibv_get_device_list(NULL);
    if (!dl) return 3;
    struct ibv_device *dev = NULL;
    for (int i = 0; dl[i]; i++)
        if (strcmp(ibv_get_device_name(dl[i]), devname) == 0) { dev = dl[i]; break; }
    if (!dev) dev = dl[0];
    struct ibv_context *ctx = ibv_open_device(dev);
    if (!ctx) return 4;
    struct ibv_pd *pd = ibv_alloc_pd(ctx);
    if (!pd) return 5;
    struct ibv_cq *cq = ibv_create_cq(ctx, 16, NULL, NULL, 0);
    if (!cq) return 6;

    const int CAP = 2000000; /* 10s x ~200k/s ceiling */
    double *lat = malloc(sizeof(double) * CAP);
    if (!lat) return 7;

    long attempts = 0, ok = 0, fail = 0;
    double deadline = now_ms() + dur * 1000.0;
    struct ibv_qp_init_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.send_cq = attr.recv_cq = cq;
    attr.qp_type = IBV_QPT_RC;
    attr.cap.max_send_wr = attr.cap.max_recv_wr = 1;
    attr.cap.max_send_sge = attr.cap.max_recv_sge = 1;

    while (now_ms() < deadline) {
        double t0 = now_ms();
        struct ibv_qp *qp = ibv_create_qp(pd, &attr);
        double t1 = now_ms();
        attempts++;
        if (qp) {
            if (ok < CAP) lat[ok++] = t1 - t0;
            ibv_destroy_qp(qp);
        } else {
            fail++;
        }
    }

    double p50 = 0, p99 = 0, thr = (double)ok / dur;
    if (ok > 0) {
        qsort(lat, ok, sizeof(double), cmp_d);
        p50 = lat[(int)(ok * 0.50)];
        p99 = lat[(int)(ok * 0.99) < ok ? (int)(ok * 0.99) : ok - 1];
    }
    FILE *fp = fopen(out, "w");
    if (!fp) return 8;
    fprintf(fp, "tenant_id,attempts,success,fail,thr_qp_s,p50_us,p99_us\n");
    fprintf(fp, "%d,%ld,%ld,%ld,%.2f,%.2f,%.2f\n", id, attempts, ok, fail, thr, p50, p99);
    fclose(fp);
    free(lat);
    ibv_destroy_cq(cq);
    ibv_dealloc_pd(pd);
    ibv_close_device(ctx);
    ibv_free_device_list(dl);
    return 0;
}
