/* exp57_worker2.c - barrier-synchronized single-tenant QP churn worker
 * (paper section 5.7). All N workers initialize first, rendezvous through
 * ready-file/start-file, then churn create/destroy of one RC QP inside the
 * common window [T0, T0+dur]. Latency unit is milliseconds (now_ms returns ms).
 *
 * Usage:
 *   exp57_worker --id=I --dur=10 --dev=mlx5_2 --out=file.csv
 *                --ready-file=/path/ready.txt --start-file=/path/start.txt
 * Protocol:
 *   1. open device / alloc PD / create CQ / one warmup create+destroy (binding)
 *   2. append own id to ready-file (O_APPEND atomic)
 *   3. poll start-file until driver writes T0 (CLOCK_MONOTONIC ns)
 *   4. sleep until T0, then churn until T0+dur*1e9
 *   5. write CSV with actual start/end mono ns and window success count
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <time.h>
#include <getopt.h>
#include <infiniband/verbs.h>

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}
static long now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000000000L + ts.tv_nsec;
}
static void sleep_ms(int ms) {
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}
static int cmp_d(const void *a, const void *b) {
    double da = *(const double *)a, db = *(const double *)b;
    return (da > db) - (da < db);
}

int main(int argc, char **argv) {
    int id = 0, dur = 10;
    const char *devname = "mlx5_2";
    const char *out = "exp57_worker.csv";
    const char *ready_file = NULL, *start_file = NULL;
    static struct option lo[] = {
        {"id", required_argument, 0, 'i'},
        {"dur", required_argument, 0, 'd'},
        {"dev", required_argument, 0, 'e'},
        {"out", required_argument, 0, 'o'},
        {"ready-file", required_argument, 0, 'r'},
        {"start-file", required_argument, 0, 's'},
        {0, 0, 0, 0}
    };
    int opt;
    while ((opt = getopt_long(argc, argv, "i:d:e:o:r:s:", lo, NULL)) != -1) {
        switch (opt) {
        case 'i': id = atoi(optarg); break;
        case 'd': dur = atoi(optarg); break;
        case 'e': devname = optarg; break;
        case 'o': out = optarg; break;
        case 'r': ready_file = optarg; break;
        case 's': start_file = optarg; break;
        default: return 2;
        }
    }
    if (!ready_file || !start_file) {
        fprintf(stderr, "worker %d: --ready-file and --start-file required\n", id);
        return 2;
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

    struct ibv_qp_init_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.send_cq = attr.recv_cq = cq;
    attr.qp_type = IBV_QPT_RC;
    attr.cap.max_send_wr = attr.cap.max_recv_wr = 1;
    attr.cap.max_send_sge = attr.cap.max_recv_sge = 1;

    /* warmup: one create+destroy so identity binding and caches are hot */
    struct ibv_qp *w = ibv_create_qp(pd, &attr);
    if (w) ibv_destroy_qp(w);

    /* rendezvous: signal ready */
    int rf = open(ready_file, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (rf < 0) return 7;
    dprintf(rf, "%d\n", id);
    close(rf);

    /* wait for driver-published T0 (monotonic ns) */
    long t0 = -1;
    for (int i = 0; i < 12000; i++) { /* up to 120 s */
        int sf = open(start_file, O_RDONLY);
        if (sf >= 0) {
            char buf[64] = {0};
            ssize_t n = read(sf, buf, sizeof(buf) - 1);
            close(sf);
            if (n > 0) { t0 = atol(buf); break; }
        }
        sleep_ms(10);
    }
    if (t0 <= 0) { fprintf(stderr, "worker %d: no T0\n", id); return 8; }

    while (now_ns() < t0) sleep_ms(5);
    while (now_ns() < t0) ; /* final busy wait for precision */
    long t_start = now_ns();
    long t_stop = t0 + (long)dur * 1000000000L;

    const int CAP = 2000000;
    double *lat = malloc(sizeof(double) * CAP);
    if (!lat) return 9;

    long attempts = 0, ok = 0, fail = 0;
    while ((attempts & 1023) != 0 || now_ns() < t_stop || attempts == 0) {
        if (now_ns() >= t_stop) break;
        double q0 = now_ms();
        struct ibv_qp *qp = ibv_create_qp(pd, &attr);
        double q1 = now_ms();
        attempts++;
        if (qp) {
            if (ok < CAP) lat[ok++] = q1 - q0; /* milliseconds */
            ibv_destroy_qp(qp);
        } else {
            fail++;
        }
    }
    long t_end = now_ns();
    long win_ok = ok; /* all successes happened inside [T0, T0+dur] */

    double p50 = 0, p99 = 0;
    if (ok > 0) {
        qsort(lat, ok, sizeof(double), cmp_d);
        p50 = lat[(int)(ok * 0.50)];
        p99 = lat[(int)(ok * 0.99) < ok ? (int)(ok * 0.99) : ok - 1];
    }
    FILE *fp = fopen(out, "w");
    if (!fp) return 10;
    fprintf(fp, "tenant_id,attempts,success,fail,win_success,start_mono_ns,end_mono_ns,p50_ms,p99_ms\n");
    fprintf(fp, "%d,%ld,%ld,%ld,%ld,%ld,%ld,%.4f,%.4f\n",
            id, attempts, ok, fail, win_ok, t_start, t_end, p50, p99);
    fclose(fp);
    free(lat);
    ibv_destroy_cq(cq);
    ibv_dealloc_pd(pd);
    ibv_close_device(ctx);
    ibv_free_device_list(dl);
    return 0;
}
