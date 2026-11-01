// Read/execute jail with a mandatory original-program denial canary.
// Native process RSS covers this small launcher and the executed verifier.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/landlock.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void die(const char *s) { perror(s); exit(126); }
static void allow(int rules, const char *path) {
    int fd = open(path, O_PATH | O_CLOEXEC);
    if (fd < 0) { if (errno == ENOENT) return; die(path); }
    struct stat st;
    if (fstat(fd, &st)) die("fstat");
    struct landlock_path_beneath_attr r = {
        .allowed_access = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE |
            (S_ISDIR(st.st_mode) ? LANDLOCK_ACCESS_FS_READ_DIR : 0), .parent_fd = fd};
    if (syscall(SYS_landlock_add_rule, rules, LANDLOCK_RULE_PATH_BENEATH, &r, 0)) die("add_rule");
    close(fd);
}
int main(int argc, char **argv) {
    if (argc < 5) return 125; // binary, allowed input dir, forbidden ELF, exec argv...
    if (strcmp(argv[2], "-") != 0) {
    struct landlock_ruleset_attr a = {.handled_access_fs =
        LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR};
    int rules = syscall(SYS_landlock_create_ruleset, &a, sizeof(a), 0);
    if (rules < 0) die("create_ruleset");
    const char *paths[] = {argv[1], argv[2], "/usr/lib", "/usr/lib64", "/lib", "/lib64",
        "/etc/ld.so.cache", "/proc/cpuinfo", "/dev/null", "/dev/urandom", NULL};
    for (int i = 0; paths[i]; i++) allow(rules, paths[i]);
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) die("no_new_privs");
    if (syscall(SYS_landlock_restrict_self, rules, 0)) die("restrict_self");
    close(rules);
    errno = 0;
    int forbidden = open(argv[3], O_RDONLY);
    if (forbidden >= 0 || errno != EACCES) {
        fprintf(stderr, "program denial canary failed: fd=%d errno=%d\n", forbidden, errno);
        return 124;
    }
    fprintf(stderr, "LANDLOCK_PROGRAM_READ_DENIED\n");
    }
    // Measure a child forked from this small native address space. Linux can
    // otherwise retain the Python pre-exec high-water mark in wait4 RSS.
    struct timespec t0, t1;
    if (clock_gettime(CLOCK_MONOTONIC, &t0)) die("clock");
    pid_t child = fork();
    if (child < 0) die("fork");
    if (child == 0) { execv(argv[1], argv + 4); die("execv"); }
    struct rusage usage;
    int status;
    while (wait4(child, &status, 0, &usage) < 0) if (errno != EINTR) die("wait4");
    if (clock_gettime(CLOCK_MONOTONIC, &t1)) die("clock");
    long long ns = (t1.tv_sec-t0.tv_sec)*1000000000LL + t1.tv_nsec-t0.tv_nsec;
    fprintf(stderr, "NATIVE_WAIT4 wall_ns=%lld user_s=%.6f system_s=%.6f rss_kib=%ld\n", ns,
        usage.ru_utime.tv_sec + usage.ru_utime.tv_usec/1e6,
        usage.ru_stime.tv_sec + usage.ru_stime.tv_usec/1e6, usage.ru_maxrss);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}
