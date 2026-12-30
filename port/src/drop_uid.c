/* drop privileges to uid/gid and execute a command: dropuid UID GID EXTRA_GID CMD... */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <grp.h>
#include <errno.h>

int main(int argc, char **argv) {
    if (argc < 5) { fprintf(stderr, "usage: %s uid gid gid2 cmd...\n", argv[0]); return 2; }
    uid_t uid = (uid_t)strtoul(argv[1], NULL, 10);
    gid_t gid = (gid_t)strtoul(argv[2], NULL, 10);
    gid_t extra = (gid_t)strtoul(argv[3], NULL, 10);
    /* include uhid (3011), readtracefs (3012) and the primary gid */
    gid_t groups[3] = { extra, 3012, gid };
    if (setgroups(3, groups) != 0) { perror("setgroups"); return 3; }
    if (setgid(gid) != 0) { perror("setgid"); return 4; }
    if (setuid(uid) != 0) { perror("setuid"); return 5; }
    unsetenv("LD_PRELOAD");
    unsetenv("LD_LIBRARY_PATH");
    execv(argv[4], &argv[4]);
    perror("execv");
    return 127;
}
