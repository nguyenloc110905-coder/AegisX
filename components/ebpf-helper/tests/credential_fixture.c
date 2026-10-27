/* Fixed, root-in-disposable-guest-only fixture. Never install SUID/file caps. */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/bpf.h>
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

static int fill_pending_map(void)
{
    /* Lab-only map fault, never a new runtime helper control or capability. */
    unsigned int id = 0;
    for (;;) {
        union bpf_attr attr = {.start_id = id};
        if (syscall(SYS_bpf, BPF_MAP_GET_NEXT_ID, &attr, sizeof(attr)))
            return 1;
        id = attr.next_id;
        memset(&attr, 0, sizeof(attr));
        attr.map_id = id;
        int fd = syscall(SYS_bpf, BPF_MAP_GET_FD_BY_ID, &attr, sizeof(attr));
        if (fd < 0)
            return 1;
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
}

int main(int argc, char **argv)
{
    if (argc > 2 || (argc == 2 && strcmp(argv[1], "overflow")))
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
    if (argc == 2) {
        if (fill_pending_map() || transition())
            return 9;
        return 0;
    }
    /* A successful syscall with identical tracked credentials is not evidence. */
    if (syscall(SYS_setresuid, -1, 0, -1) || transition())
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
    return 0;
}
