/* Fixed, root-in-disposable-guest-only fixture. Never install SUID/file caps. */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/bpf.h>
#include <linux/capability.h>
#include <sched.h>
#include <stdint.h>
#include <string.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int transition(void)
{
    long tid = syscall(SYS_gettid);
    if (syscall(SYS_setresuid, -1, 1000, -1) || geteuid() != 1000 ||
        syscall(SYS_setresuid, -1, 0, -1) || geteuid() != 0)
        return 1;
    printf("{\"fixture\":\"drop_regain\",\"tgid\":%d,\"tid\":%ld}\n", getpid(), tid);
    fflush(stdout);
    return 0;
}

static void *worker(void *unused)
{
    (void)unused;
    return (void *)(long)transition();
}

static void *exec_worker(void *unused)
{
    (void)unused;
    if (transition())
        _exit(20);
    execl("/usr/bin/true", "true", NULL);
    _exit(21);
}

static void *surviving_worker(void *unused)
{
    (void)unused;
    char path[128], line[512];
    snprintf(path, sizeof(path), "/proc/%d/task/%d/stat", getpid(), getpid());
    for (int i = 0; i < 30; i++) {
        FILE *stream = fopen(path, "r");
        if (!stream)
            _exit(22);
        char *read = fgets(line, sizeof(line), stream);
        fclose(stream);
        char *end = read ? strrchr(line, ')') : NULL;
        if (end && end[1] == ' ' && end[2] == 'Z')
            return (void *)(long)transition();
        usleep(100000);
    }
    _exit(23);
}

static int wait_success(pid_t pid)
{
    int status;
    return pid < 0 || waitpid(pid, &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status);
}

static int extended_cases(void)
{
    pid_t ns = fork();
    if (!ns)
        _exit(unshare(CLONE_NEWUSER) ? 24 : 0);
    if (wait_success(ns))
        return 1;
    for (int scenario = 0; scenario < 2; scenario++) {
        pid_t child = fork();
        if (!child) {
            pthread_t thread;
            if (pthread_create(&thread, NULL, scenario == 0 ? exec_worker : surviving_worker, NULL))
                _exit(25);
            if (scenario == 0) {
                void *result;
                pthread_join(thread, &result);
                _exit(26); /* exec_worker must replace this process instead. */
            }
            pthread_exit(NULL);
        }
        if (wait_success(child))
            return 1;
    }
    return 0;
}

static int capability_only(void)
{
    struct __user_cap_header_struct header = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct saved[2], temporary[2];
    if (syscall(SYS_capget, &header, saved))
        return 1;
    memcpy(temporary, saved, sizeof(saved));
    temporary[0].effective &= ~1U; /* Drop/restore CAP_CHOWN only, not UID/GID. */
    return syscall(SYS_capset, &header, temporary) || syscall(SYS_capset, &header, saved);
}

static int pending_map_fd(void)
{
    /* Lab-only map fault, never a new runtime helper control or capability. */
    unsigned int id = 0;
    for (;;) {
        union bpf_attr attr;
        memset(&attr, 0, sizeof(attr));
        attr.start_id = id;
        if (syscall(SYS_bpf, BPF_MAP_GET_NEXT_ID, &attr, sizeof(attr))) {
            perror("pending map enumeration");
            return -1;
        }
        id = attr.next_id;
        memset(&attr, 0, sizeof(attr));
        attr.map_id = id;
        int fd = syscall(SYS_bpf, BPF_MAP_GET_FD_BY_ID, &attr, sizeof(attr));
        if (fd < 0) {
            perror("pending map open");
            return -1;
        }
        struct bpf_map_info info = {};
        memset(&attr, 0, sizeof(attr));
        attr.info.bpf_fd = fd;
        attr.info.info_len = sizeof(info);
        attr.info.info = (uintptr_t)&info;
        int query = syscall(SYS_bpf, BPF_OBJ_GET_INFO_BY_FD, &attr, sizeof(attr));
        if (query || strcmp(info.name, "pending") || info.type != BPF_MAP_TYPE_HASH ||
            info.key_size != 16 || info.value_size != 136 || info.max_entries != 8192) {
            close(fd);
            continue;
        }
        return fd;
    }
}

static int fill_pending_map(void)
{
    int fd = pending_map_fd();
    if (fd < 0)
        return 1;
    union bpf_attr attr;
    unsigned char value[136] = {};
    for (uint64_t i = 0; i < 8192; i++) {
            struct { uint32_t tgid, tid; uint64_t start; } key = {0, 0, i};
            memset(&attr, 0, sizeof(attr));
            attr.map_fd = fd;
            attr.key = (uintptr_t)&key;
            attr.value = (uintptr_t)value;
            attr.flags = BPF_NOEXIST;
            if (syscall(SYS_bpf, BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr)) && errno != E2BIG) {
                close(fd);
                return 1;
            }
    }
    close(fd);
    return 0;
}

static int inject_reentry(void)
{
    if (transition())
        return 1;
    unsigned long long start = 0;
    for (int attempt = 0; attempt < 100 && !start; attempt++) {
        FILE *stream = fopen("/home/aegisxlab/credential-lab/task-start-ns", "r");
        if (stream) {
            if (fscanf(stream, "%llu", &start) != 1)
                start = 0;
            fclose(stream);
        }
        if (!start)
            usleep(100000);
    }
    if (!start) {
        perror("task marker read");
        return 1;
    }
    int fd = pending_map_fd();
    if (fd < 0)
        return 1;
    struct { uint32_t tgid, tid; uint64_t start; } key = {getpid(), getpid(), start};
    unsigned char value[136] = {};
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = fd;
    attr.key = (uintptr_t)&key;
    attr.value = (uintptr_t)value;
    attr.flags = BPF_NOEXIST;
    if (syscall(SYS_bpf, BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr))) {
        perror("pending collision insertion");
        close(fd);
        return 1;
    }
    if (transition()) {
        perror("pending collision transition");
        close(fd);
        return 1;
    }
    attr.flags = 0;
    errno = 0;
    int cleaned = syscall(SYS_bpf, BPF_MAP_LOOKUP_ELEM, &attr, sizeof(attr)) == -1 && errno == ENOENT;
    close(fd);
    printf("{\"fixture\":\"reentry\",\"pending_cleaned\":%s}\n", cleaned ? "true" : "false");
    return !cleaned;
}

static int pid_reuse(void)
{
    /* Guest-only PID allocator exercise; restore the original limit on every path. */
    FILE *limit = fopen("/proc/sys/kernel/pid_max", "r+");
    int original = 0, result = 1;
    if (!limit || fscanf(limit, "%d", &original) != 1) {
        if (limit)
            fclose(limit);
        return 1;
    }
    rewind(limit);
    if (fprintf(limit, "1024\n") > 0 && !fflush(limit)) {
        unsigned char seen[1024] = {};
        for (int attempt = 0; attempt < 4096; attempt++) {
            pid_t child = fork();
            if (!child) {
                int failed = syscall(SYS_setresuid, -1, 1000, -1) ||
                             syscall(SYS_setresuid, -1, 0, -1);
                _exit(failed ? 1 : 0);
            }
            if (wait_success(child) || child <= 0 || child >= 1024)
                break;
            if (seen[child]) {
                printf("{\"fixture\":\"pid_reuse\",\"reused_pid\":%d}\n", child);
                result = 0;
                break;
            }
            seen[child] = 1;
        }
    }
    rewind(limit);
    if (fprintf(limit, "%d\n", original) < 0 || fflush(limit))
        result = 1;
    fclose(limit);
    return result;
}

int main(int argc, char **argv)
{
    if (argc > 2 || (argc == 2 && strcmp(argv[1], "overflow") && strcmp(argv[1], "extended")
                    && strcmp(argv[1], "reentry") && strcmp(argv[1], "read-fault") && strcmp(argv[1], "unsupported")
                    && strcmp(argv[1], "ring-loss") && strcmp(argv[1], "pid-reuse")))
        return 2;
    if (getuid() || access("/etc/aegisx-disposable-lab", R_OK))
        return 2;
    printf("{\"fixture\":\"ready\",\"tgid\":%d}\n", getpid());
    fflush(stdout);
    unsigned int attempts = 0;
    while (access("/home/aegisxlab/credential-lab/trigger", F_OK)) {
        if (++attempts > 300)
            return 3;
        usleep(100000);
    }
    if (argc == 2 && !strcmp(argv[1], "overflow")) {
        if (fill_pending_map() || transition())
            return 9;
        return 0;
    }
    if (argc == 2 && !strcmp(argv[1], "reentry"))
        return inject_reentry() ? 11 : 0;
    if (argc == 2 && !strcmp(argv[1], "pid-reuse"))
        return pid_reuse() ? 13 : 0;
    if (argc == 2 && !strcmp(argv[1], "ring-loss")) {
        for (int i = 0; i < 12000; i++) {
            if (syscall(SYS_setresuid, -1, 1000, -1) || syscall(SYS_setresuid, -1, 0, -1))
                return 12;
        }
        return 0;
    }
    if (argc == 2 && (!strcmp(argv[1], "read-fault") || !strcmp(argv[1], "unsupported")))
        return transition();
    /* A successful syscall with identical tracked credentials is not evidence. */
    if (capability_only() || syscall(SYS_setresuid, -1, 0, -1) || transition())
        return 4;
    pthread_t thread;
    void *result = NULL;
    if (pthread_create(&thread, NULL, worker, NULL) || pthread_join(thread, &result) || result)
        return 5;
    pid_t denied = fork();
    if (!denied) {
        if (setresuid(1000, 1000, 1000))
            _exit(6);
        errno = 0;
        int rejected = setuid(0) == -1 && errno == EPERM;
        printf("{\"fixture\":\"denied\",\"tgid\":%d,\"rejected\":%s}\n", getpid(), rejected ? "true" : "false");
        fflush(stdout);
        _exit(rejected ? 0 : 7);
    }
    int status;
    if (denied < 0 || waitpid(denied, &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status))
        return 8;
    if (argc == 2 && extended_cases())
        return 10;
    return 0;
}
