#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define CONTROL_SOCKET_DEFAULT "/tmp/rdma_tenant_manager.sock"

static const char *control_socket_path(void) {
    const char *path = getenv("MTRDMA_CONTROL_SOCKET");
    return path && path[0] ? path : CONTROL_SOCKET_DEFAULT;
}

static int send_command(const char *command) {
    int fd;
    char response[4096];
    struct sockaddr_un addr;
    ssize_t n;
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) { perror("socket"); return 1; }
    memset(&addr, 0, sizeof(addr)); addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", control_socket_path());
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("connect (is tenant_manager_daemon running?)"); close(fd); return 1;
    }
    if (send(fd, command, strlen(command), 0) < 0) { perror("send"); close(fd); return 1; }
    n = recv(fd, response, sizeof(response) - 1, 0);
    close(fd);
    if (n <= 0) { fprintf(stderr, "no response from daemon\n"); return 1; }
    response[n] = '\0';
    fputs(response, stdout);
    return strncmp(response, "OK ", 3) == 0 ? 0 : 1;
}

static void usage(const char *prog) {
    fprintf(stderr, "Usage: %s bind <cgroup-prefix> <tenant>\n", prog);
    fprintf(stderr, "       %s unbind <cgroup-prefix>\n", prog);
    fprintf(stderr, "       %s bindings\n", prog);
    fprintf(stderr, "       %s delete <tenant>\n", prog);
    fprintf(stderr, "       %s update <tenant> <qp> <mr> <memory_mb>\n", prog);
    fprintf(stderr, "       %s recover <tenant> <pid> <start_time>\n", prog);
}

int main(int argc, char **argv) {
    char command[1024];
    if (argc == 5 && strcmp(argv[1], "recover") == 0) {
        snprintf(command, sizeof(command), "RECOVER_PENDING %s %s %s\n", argv[2], argv[3], argv[4]);
    } else if (argc >= 4 && strcmp(argv[1], "bind") == 0) {
        snprintf(command, sizeof(command), "BIND_PREFIX %s %s\n", argv[2], argv[3]);
    } else if (argc >= 3 && strcmp(argv[1], "unbind") == 0) {
        snprintf(command, sizeof(command), "UNBIND_PREFIX %s\n", argv[2]);
    } else if (argc >= 2 && strcmp(argv[1], "bindings") == 0) {
        snprintf(command, sizeof(command), "LIST_BINDINGS\n");
    } else if (argc >= 3 && strcmp(argv[1], "delete") == 0) {
        snprintf(command, sizeof(command), "DELETE %s\n", argv[2]);
    } else if (argc >= 6 && strcmp(argv[1], "update") == 0) {
        snprintf(command, sizeof(command), "UPDATE_QUOTA %s %s %s %s\n",
                 argv[2], argv[3], argv[4], argv[5]);
    } else {
        usage(argv[0]); return 2;
    }
    return send_command(command);
}
