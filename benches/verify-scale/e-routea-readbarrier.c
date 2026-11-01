/* Read barrier for the program-free verifier control, Linux Landlock ABI 1.
 * No privilege or namespace setup. Refuse unsupported kernels; never fall back.
 * Allow only the verifier, shared libraries and its input-only current directory.
 */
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

static void die(const char *s) { perror(s); exit(125); }
static void allow(int rules, const char *path, int executable, int optional) {
    int fd = open(path, O_PATH | O_CLOEXEC);
    if (fd < 0) { if (optional && errno == ENOENT) return; die(path); }
    struct stat st;
    if (fstat(fd, &st)) die("fstat");
    struct landlock_path_beneath_attr a = {
        .parent_fd = fd,
        .allowed_access = LANDLOCK_ACCESS_FS_READ_FILE |
            (S_ISDIR(st.st_mode) ? LANDLOCK_ACCESS_FS_READ_DIR : 0) |
            (executable ? LANDLOCK_ACCESS_FS_EXECUTE : 0),
    };
    if (syscall(SYS_landlock_add_rule, rules, LANDLOCK_RULE_PATH_BENEATH, &a, 0)) die("landlock_add_rule");
    close(fd);
}
int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: readbarrier denied-guest verifier [args...]\n"); return 125; }
    if (access(argv[1], R_OK)) die("guest must be readable before restriction");
    int abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 1) die("Landlock unavailable");
    struct landlock_ruleset_attr a = { .handled_access_fs =
        LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_EXECUTE };
    int rules = syscall(SYS_landlock_create_ruleset, &a, sizeof(a.handled_access_fs), 0);
    if (rules < 0) die("landlock_create_ruleset");
    allow(rules, ".", 0, 0);
    allow(rules, argv[2], 1, 0);
    allow(rules, "/lib", 1, 1);
    allow(rules, "/lib64", 1, 1);
    allow(rules, "/usr/lib", 1, 1);
    allow(rules, "/etc/ld.so.cache", 0, 1);
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) die("no_new_privs");
    if (syscall(SYS_landlock_restrict_self, rules, 0)) die("landlock_restrict_self");
    close(rules);
    int fd = open(argv[1], O_RDONLY | O_CLOEXEC);
    if (fd >= 0) { close(fd); fprintf(stderr, "guest readable inside barrier\n"); return 125; }
    if (errno != EACCES) die("guest denial must be EACCES");
    fprintf(stderr, "PROGRAM_READ_DENIED abi=%d errno=EACCES\n", abi);
    execv(argv[2], &argv[2]);
    die("exec verifier");
}
