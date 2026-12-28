#define _GNU_SOURCE
#include "rdma_reconcile.h"

#include <errno.h>
#include <linux/netlink.h>
#include <rdma/rdma_netlink.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define RDMA_DUMP_BUFFER_SIZE (1024U * 1024U)
#define RDMA_MAX_DEVICES 128

typedef int (*message_cb)(struct nlmsghdr *, void *);

enum { RES_KIND_QP = 0, RES_KIND_MR = 1, RES_KIND_CQ = 2, RES_KIND_PD = 3 };

static int add_row(mtrdma_rdma_pid_usage_t *rows, size_t capacity,
                   size_t *row_count, pid_t pid, int kind, uint64_t bytes) {
    if (pid <= 0) return 0;
    size_t i;
    for (i = 0; i < *row_count; i++) {
        if (rows[i].pid == pid) break;
    }
    if (i == *row_count) {
        if (*row_count >= capacity) { errno = ENOSPC; return -1; }
        memset(&rows[i], 0, sizeof(rows[i]));
        rows[i].pid = pid;
        (*row_count)++;
    }
    if (kind == RES_KIND_QP) rows[i].qp_count++;
    else if (kind == RES_KIND_MR) { rows[i].mr_count++; rows[i].mr_bytes += bytes; }
    else if (kind == RES_KIND_CQ) rows[i].cq_count++;
    else if (kind == RES_KIND_PD) rows[i].pd_count++;
    return 0;
}

static int parse_device_message(struct nlmsghdr *nlh, void *opaque) {
    unsigned int *devices = opaque;
    int rem = (int)nlh->nlmsg_len - (int)NLMSG_LENGTH(0);
    struct nlattr *attr = (struct nlattr *)NLMSG_DATA(nlh);
    for (; rem >= (int)sizeof(*attr) && attr->nla_len >= NLA_HDRLEN &&
           attr->nla_len <= rem; rem -= NLA_ALIGN(attr->nla_len),
           attr = (struct nlattr *)((char *)attr + NLA_ALIGN(attr->nla_len))) {
        if ((attr->nla_type & NLA_TYPE_MASK) == RDMA_NLDEV_ATTR_DEV_INDEX &&
            attr->nla_len >= NLA_HDRLEN + sizeof(uint32_t)) {
            uint32_t index;
            memcpy(&index, (char *)attr + NLA_HDRLEN, sizeof(index));
            if (index < RDMA_MAX_DEVICES) devices[index] = 1;
        }
    }
    return 0;
}

static int parse_resource_entry(struct nlattr *entry, int kind,
                                mtrdma_rdma_pid_usage_t *rows,
                                size_t capacity, size_t *row_count) {
    int rem = (int)entry->nla_len - NLA_HDRLEN;
    struct nlattr *attr = (struct nlattr *)((char *)entry + NLA_HDRLEN);
    pid_t pid = 0;
    uint64_t bytes = 0;
    for (; rem >= (int)sizeof(*attr) && attr->nla_len >= NLA_HDRLEN &&
           attr->nla_len <= rem; rem -= NLA_ALIGN(attr->nla_len),
           attr = (struct nlattr *)((char *)attr + NLA_ALIGN(attr->nla_len))) {
        uint16_t type = attr->nla_type & NLA_TYPE_MASK;
        if (type == RDMA_NLDEV_ATTR_RES_PID &&
            attr->nla_len >= NLA_HDRLEN + sizeof(uint32_t)) {
            uint32_t value;
            memcpy(&value, (char *)attr + NLA_HDRLEN, sizeof(value));
            pid = (pid_t)value;
        } else if (kind == RES_KIND_MR && type == RDMA_NLDEV_ATTR_RES_MRLEN &&
                   attr->nla_len >= NLA_HDRLEN + sizeof(uint64_t)) {
            memcpy(&bytes, (char *)attr + NLA_HDRLEN, sizeof(bytes));
        }
    }
    return add_row(rows, capacity, row_count, pid, kind, bytes);
}

typedef struct {
    int kind;
    mtrdma_rdma_pid_usage_t *rows;
    size_t capacity;
    size_t *row_count;
} resource_parse_ctx_t;

static int parse_resource_message(struct nlmsghdr *nlh, void *opaque) {
    resource_parse_ctx_t *ctx = opaque;
    uint16_t container_type = 0, entry_type = 0;
    if (ctx->kind == RES_KIND_QP) {
        container_type = RDMA_NLDEV_ATTR_RES_QP; entry_type = RDMA_NLDEV_ATTR_RES_QP_ENTRY;
    } else if (ctx->kind == RES_KIND_MR) {
        container_type = RDMA_NLDEV_ATTR_RES_MR; entry_type = RDMA_NLDEV_ATTR_RES_MR_ENTRY;
    } else if (ctx->kind == RES_KIND_CQ) {
        container_type = RDMA_NLDEV_ATTR_RES_CQ; entry_type = RDMA_NLDEV_ATTR_RES_CQ_ENTRY;
    } else if (ctx->kind == RES_KIND_PD) {
        container_type = RDMA_NLDEV_ATTR_RES_PD; entry_type = RDMA_NLDEV_ATTR_RES_PD_ENTRY;
    }
    int rem = (int)nlh->nlmsg_len - (int)NLMSG_LENGTH(0);
    struct nlattr *attr = (struct nlattr *)NLMSG_DATA(nlh);
    for (; rem >= (int)sizeof(*attr) && attr->nla_len >= NLA_HDRLEN &&
           attr->nla_len <= rem; rem -= NLA_ALIGN(attr->nla_len),
           attr = (struct nlattr *)((char *)attr + NLA_ALIGN(attr->nla_len))) {
        if ((attr->nla_type & NLA_TYPE_MASK) != container_type) continue;
        int nested_rem = (int)attr->nla_len - NLA_HDRLEN;
        struct nlattr *nested = (struct nlattr *)((char *)attr + NLA_HDRLEN);
        for (; nested_rem >= (int)sizeof(*nested) && nested->nla_len >= NLA_HDRLEN &&
               nested->nla_len <= nested_rem;
             nested_rem -= NLA_ALIGN(nested->nla_len),
             nested = (struct nlattr *)((char *)nested + NLA_ALIGN(nested->nla_len))) {
            if ((nested->nla_type & NLA_TYPE_MASK) == entry_type &&
                parse_resource_entry(nested, ctx->kind, ctx->rows,
                                     ctx->capacity, ctx->row_count) != 0)
                return -1;
        }
    }
    return 0;
}

static int netlink_dump(int fd, uint16_t command, int has_dev, uint32_t dev_index,
                        message_cb callback, void *opaque, uint32_t sequence) {
    char request[NLMSG_SPACE(NLA_ALIGN(NLA_HDRLEN + sizeof(uint32_t)))] = {0};
    struct nlmsghdr *nlh = (struct nlmsghdr *)request;
    nlh->nlmsg_len = NLMSG_LENGTH(0);
    nlh->nlmsg_type = RDMA_NL_GET_TYPE(RDMA_NL_NLDEV, command);
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    nlh->nlmsg_seq = sequence;
    if (has_dev) {
        struct nlattr *attr = (struct nlattr *)(request + NLMSG_ALIGN(nlh->nlmsg_len));
        attr->nla_type = RDMA_NLDEV_ATTR_DEV_INDEX;
        attr->nla_len = NLA_HDRLEN + sizeof(dev_index);
        memcpy((char *)attr + NLA_HDRLEN, &dev_index, sizeof(dev_index));
        nlh->nlmsg_len = NLMSG_ALIGN(nlh->nlmsg_len) + NLA_ALIGN(attr->nla_len);
    }
    struct sockaddr_nl kernel = {.nl_family = AF_NETLINK};
    if (sendto(fd, nlh, nlh->nlmsg_len, 0,
               (struct sockaddr *)&kernel, sizeof(kernel)) < 0) return -1;

    char *buffer = malloc(RDMA_DUMP_BUFFER_SIZE);
    if (!buffer) return -1;
    int result = 0;
    for (;;) {
        ssize_t received = recv(fd, buffer, RDMA_DUMP_BUFFER_SIZE, 0);
        if (received < 0) { result = -1; break; }
        int remaining = (int)received;
        for (nlh = (struct nlmsghdr *)buffer; NLMSG_OK(nlh, remaining);
             nlh = NLMSG_NEXT(nlh, remaining)) {
            if (nlh->nlmsg_seq != sequence) continue;
            if (nlh->nlmsg_type == NLMSG_DONE) {
                if (nlh->nlmsg_flags & NLM_F_DUMP_INTR) { errno = EAGAIN; result = -1; }
                goto done;
            }
            if (nlh->nlmsg_type == NLMSG_ERROR) {
                struct nlmsgerr *error = NLMSG_DATA(nlh);
                errno = error->error ? -error->error : EPROTO;
                result = -1;
                goto done;
            }
            if (callback && callback(nlh, opaque) != 0) { result = -1; goto done; }
        }
    }
done:
    free(buffer);
    return result;
}

int mtrdma_rdma_collect(mtrdma_rdma_pid_usage_t *rows, size_t capacity,
                        size_t *row_count) {
    if (!rows || capacity == 0 || !row_count) { errno = EINVAL; return -1; }
    *row_count = 0;
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_RDMA);
    if (fd < 0) return -1;
    struct timeval timeout = {.tv_sec = 2, .tv_usec = 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    struct sockaddr_nl local = {.nl_family = AF_NETLINK};
    if (bind(fd, (struct sockaddr *)&local, sizeof(local)) != 0) {
        close(fd); return -1;
    }

    unsigned int devices[RDMA_MAX_DEVICES] = {0};
    uint32_t seq = (uint32_t)getpid() ^ (uint32_t)time(NULL);
    if (netlink_dump(fd, RDMA_NLDEV_CMD_GET, 0, 0,
                     parse_device_message, devices, ++seq) != 0) {
        close(fd); return -1;
    }
    int found_device = 0;
    for (uint32_t dev = 0; dev < RDMA_MAX_DEVICES; dev++) {
        if (!devices[dev]) continue;
        found_device = 1;
        resource_parse_ctx_t qp_ctx = {RES_KIND_QP, rows, capacity, row_count};
        resource_parse_ctx_t mr_ctx = {RES_KIND_MR, rows, capacity, row_count};
        resource_parse_ctx_t cq_ctx = {RES_KIND_CQ, rows, capacity, row_count};
        resource_parse_ctx_t pd_ctx = {RES_KIND_PD, rows, capacity, row_count};
        if (netlink_dump(fd, RDMA_NLDEV_CMD_RES_QP_GET, 1, dev,
                         parse_resource_message, &qp_ctx, ++seq) != 0 ||
            netlink_dump(fd, RDMA_NLDEV_CMD_RES_MR_GET, 1, dev,
                         parse_resource_message, &mr_ctx, ++seq) != 0 ||
            netlink_dump(fd, RDMA_NLDEV_CMD_RES_CQ_GET, 1, dev,
                         parse_resource_message, &cq_ctx, ++seq) != 0 ||
            netlink_dump(fd, RDMA_NLDEV_CMD_RES_PD_GET, 1, dev,
                         parse_resource_message, &pd_ctx, ++seq) != 0) {
            close(fd); return -1;
        }
    }
    close(fd);
    if (!found_device) { errno = ENODEV; return -1; }
    return 0;
}
