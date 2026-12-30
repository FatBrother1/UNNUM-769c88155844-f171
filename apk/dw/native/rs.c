/* rs - minimal authenticated root command server for DirtyWrap f171.
 * Started by dfroot.ko's usermodehelper shell (uid 0, permissive SELinux).
 * Reads token from the token file next to this executable, listens on 127.0.0.1:45678.
 * Protocol: client sends "TOKEN <hex>\n"; server replies "DFROOT_READY uid=.. euid=.. pid=..\n";
 * client sends "CMD <shell command>\n"; server runs /system/bin/sh -c <cmd>,
 * streams output, then "\n__END__ rc=<n>\n".
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define PORT 45678
#define READY_PATH "/dev/dfready"

static char g_token[64];

/* The token lives next to this executable (the app's files directory). */
static int read_token(void) {
    char exe[256], path[320];
    ssize_t rl = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    if (rl <= 0) return -1;
    exe[rl] = 0;
    char *slash = strrchr(exe, '/');
    if (!slash) return -1;
    *slash = 0;
    snprintf(path, sizeof(path), "%s/token", exe);
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, g_token, sizeof(g_token) - 1);
    close(fd);
    if (n <= 0) return -1;
    g_token[n] = 0;
    while (n > 0 && (g_token[n - 1] == '\n' || g_token[n - 1] == '\r'))
        g_token[--n] = 0;
    return n > 0 ? 0 : -1;
}

static ssize_t read_line(int fd, char *buf, size_t cap) {
    size_t i = 0;
    while (i + 1 < cap) {
        char ch;
        ssize_t r = read(fd, &ch, 1);
        if (r < 0) return -1;
        if (r == 0) break;
        if (ch == '\n') break;
        if (ch != '\r') buf[i++] = ch;
    }
    buf[i] = 0;
    return (ssize_t)i;
}

static void handle(int c) {
    char line[4096];
    if (read_line(c, line, sizeof(line)) <= 0) { close(c); return; }
    if (strncmp(line, "TOKEN ", 6) != 0 || strcmp(line + 6, g_token) != 0) {
        dprintf(c, "DENIED\n");
        close(c);
        return;
    }
    dprintf(c, "DFROOT_READY uid=%d euid=%d pid=%d\n", getuid(), geteuid(), getpid());
    if (read_line(c, line, sizeof(line)) <= 0) { close(c); return; }
    if (strncmp(line, "CMD ", 4) != 0) { close(c); return; }
    const char *cmd = line + 4;
    pid_t pid = fork();
    if (pid == 0) {
        signal(SIGCHLD, SIG_DFL);
        signal(SIGPIPE, SIG_DFL);
        dup2(c, 0); dup2(c, 1); dup2(c, 2);
        execl("/system/bin/sh", "sh", "-c", cmd, (char *)NULL);
        _exit(127);
    }
    int st = 0;
    pid_t w;
    if (pid > 0) {
        do { w = waitpid(pid, &st, 0); } while (w < 0 && errno == EINTR);
        if (w < 0) st = 1 << 8;
    }
    int rc = WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
    dprintf(c, "\n__END__ rc=%d\n", rc);
    close(c);
}

int main(void) {
    signal(SIGCHLD, SIG_DFL);
    signal(SIGPIPE, SIG_IGN);
    if (read_token() != 0) return 1;
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return 1;
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(PORT);
    if (bind(s, (struct sockaddr *)&a, sizeof(a)) < 0) return 1;
    if (listen(s, 16) < 0) return 1;
    int fd = open(READY_PATH, O_CREAT | O_WRONLY, 0644);
    if (fd >= 0) close(fd);
    for (;;) {
        while (waitpid(-1, NULL, WNOHANG) > 0) {}
        int c = accept(s, NULL, NULL);
        if (c < 0) continue;
        pid_t p = fork();
        if (p == 0) {
            close(s);
            handle(c);
            _exit(0);
        }
        close(c);
    }
}
