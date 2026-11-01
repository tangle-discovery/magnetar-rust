#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/landlock.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

/* Read/execute allowlist, no privilege escalation or mount namespace needed. */
static int allow(int fd, const char *path) {
    int p = open(path, O_PATH | O_CLOEXEC);
    if (p < 0) return errno == ENOENT ? 0 : -1;
    struct stat st;
    if (fstat(p, &st)) return -1;
    struct landlock_path_beneath_attr a = {
        .allowed_access = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_EXECUTE,
        .parent_fd = p,
    };
    if (S_ISDIR(st.st_mode)) a.allowed_access |= LANDLOCK_ACCESS_FS_READ_DIR;
    int r = syscall(SYS_landlock_add_rule, fd, LANDLOCK_RULE_PATH_BENEATH, &a, 0);
    close(p);
    return r;
}
int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: landlock JAIL EXEC [ARGS...]\n"); return 2; }
    int abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 1) { perror("landlock ABI"); return 125; }
    struct landlock_ruleset_attr r = {.handled_access_fs =
        LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR};
    int fd = syscall(SYS_landlock_create_ruleset, &r, sizeof(r), 0);
    if (fd < 0) { perror("create ruleset"); return 125; }
    const char *paths[] = {argv[1], argv[2], "/usr/lib", "/lib", "/lib64",
                          "/etc/ld.so.cache", "/dev/null", "/proc", "/sys"};
    for (unsigned i = 0; i < sizeof(paths)/sizeof(*paths); ++i)
        if (allow(fd, paths[i])) { perror(paths[i]); return 125; }
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
        syscall(SYS_landlock_restrict_self, fd, 0)) {
        perror("restrict self"); return 125;
    }
    close(fd);
    execv(argv[2], &argv[2]);
    perror("execv"); return 126;
}
