// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/*
 * AegisX exec guard: decide at exec time, BEFORE the new program runs.
 *
 * Hook: LSM bprm_check_security (called for the binary and again for a script's
 * interpreter). Only three high-confidence shapes are refused, each something
 * ordinary desktop software practically never does:
 *
 *   SHELL_SOCKET  a shell started with BOTH stdin and stdout on an inet socket —
 *                 the instant a reverse shell is born (bash -i >& /dev/tcp/…,
 *                 nc -e /bin/sh, perl/python dup2 + exec sh).
 *   MEMFD         a program executed from an anonymous memory file (fileless),
 *                 except container runtimes that re-exec themselves that way.
 *   SHM           a program executed from /dev/shm.
 *
 * Only accounts with uid >= min_uid (regular users) are guarded. The mode lives
 * in a map the guard process owns, so it can fall back to audit (never deny) if
 * its start-up self-test or circuit breaker says something is wrong.
 */
#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "exec_guard.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define EPERM 1
#define AX_S_IFMT 0170000
#define AX_S_IFSOCK 0140000
#define AX_S_IFIFO 0010000
#define AX_AF_INET 2
#define AX_AF_INET6 10
#define AX_TMPFS_MAGIC 0x01021994

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct aegisx_guard_config);
} guard_config SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

static __always_inline int prefix(const char *s, const char *p, int n)
{
    for (int i = 0; i < n; i++)
        if (s[i] != p[i])
            return 0;
    return 1;
}

/* n includes the terminating NUL, so "sh" never matches "shred". */
#define EQ(s, lit) prefix((s), (lit), sizeof(lit))

static __always_inline int is_shell(const char *name)
{
    return EQ(name, "bash") || EQ(name, "sh") || EQ(name, "dash") || EQ(name, "zsh") ||
           EQ(name, "ksh") || EQ(name, "mksh") || EQ(name, "ash") || EQ(name, "fish") ||
           EQ(name, "tcsh") || EQ(name, "csh") || EQ(name, "busybox");
}

static __always_inline int memfd_allowed(const char *comm)
{
    return prefix(comm, "runc", 4) || prefix(comm, "crun", 4) || prefix(comm, "conmon", 6) ||
           prefix(comm, "podman", 6) || prefix(comm, "containerd", 10) ||
           prefix(comm, "youki", 5);
}

static __always_inline int fd_is_inet_socket(struct file **fds, unsigned int max_fds, int index)
{
    struct file *file = NULL;
    struct socket *sock = NULL;
    umode_t mode = 0;
    __u16 family = 0;

    if ((unsigned int)index >= max_fds)
        return 0;
    if (bpf_probe_read_kernel(&file, sizeof(file), &fds[index]) || !file)
        return 0;
    if (BPF_CORE_READ_INTO(&mode, file, f_inode, i_mode))
        return 0;
    if ((mode & AX_S_IFMT) != AX_S_IFSOCK)
        return 0;
    if (BPF_CORE_READ_INTO(&sock, file, private_data) || !sock)
        return 0;
    if (BPF_CORE_READ_INTO(&family, sock, sk, __sk_common.skc_family))
        return 0;
    return family == AX_AF_INET || family == AX_AF_INET6;
}

static __always_inline int stdin_is_pipe(void)
{
    struct task_struct *task = bpf_get_current_task_btf();
    struct files_struct *files = NULL;
    struct fdtable *fdt = NULL;
    struct file **fds = NULL;
    struct file *file = NULL;
    unsigned int max_fds = 0;
    umode_t mode = 0;

    if (BPF_CORE_READ_INTO(&files, task, files) || !files)
        return 0;
    if (BPF_CORE_READ_INTO(&fdt, files, fdt) || !fdt)
        return 0;
    if (BPF_CORE_READ_INTO(&fds, fdt, fd) || !fds)
        return 0;
    if (BPF_CORE_READ_INTO(&max_fds, fdt, max_fds) || max_fds < 1)
        return 0;
    if (bpf_probe_read_kernel(&file, sizeof(file), &fds[0]) || !file)
        return 0;
    if (BPF_CORE_READ_INTO(&mode, file, f_inode, i_mode))
        return 0;
    return (mode & AX_S_IFMT) == AX_S_IFIFO;
}

static __always_inline int stdio_is_network(void)
{
    struct task_struct *task = bpf_get_current_task_btf();
    struct files_struct *files = NULL;
    struct fdtable *fdt = NULL;
    struct file **fds = NULL;
    unsigned int max_fds = 0;

    if (BPF_CORE_READ_INTO(&files, task, files) || !files)
        return 0;
    if (BPF_CORE_READ_INTO(&fdt, files, fdt) || !fdt)
        return 0;
    if (BPF_CORE_READ_INTO(&fds, fdt, fd) || !fds)
        return 0;
    if (BPF_CORE_READ_INTO(&max_fds, fdt, max_fds))
        return 0;
    return fd_is_inet_socket(fds, max_fds, 0) && fd_is_inet_socket(fds, max_fds, 1);
}

static __always_inline int on_dev_shm(struct file *file)
{
    struct vfsmount *vfs = NULL;
    struct mount *mnt;
    const unsigned char *point = NULL;
    unsigned long magic = 0;
    char name[8] = {};

    if (BPF_CORE_READ_INTO(&magic, file, f_inode, i_sb, s_magic) || magic != AX_TMPFS_MAGIC)
        return 0;
    if (BPF_CORE_READ_INTO(&vfs, file, f_path.mnt) || !vfs)
        return 0;
    mnt = (struct mount *)((void *)vfs - bpf_core_field_offset(struct mount, mnt));
    if (BPF_CORE_READ_INTO(&point, mnt, mnt_mountpoint, d_name.name) || !point)
        return 0;
    bpf_probe_read_kernel_str(name, sizeof(name), point);
    return EQ(name, "shm");
}

SEC("lsm/bprm_check_security")
int BPF_PROG(aegisx_exec_guard, struct linux_binprm *bprm, int ret)
{
    struct aegisx_guard_config *cfg;
    struct aegisx_guard_event *event;
    struct file *file = NULL;
    const unsigned char *dname = NULL;
    char name[AEGISX_NAME_LEN] = {};
    char comm[16] = {};
    __u32 key = 0, uid, reason = 0;
    int deny;

    if (ret)
        return ret; /* an earlier LSM already refused */
    cfg = bpf_map_lookup_elem(&guard_config, &key);
    if (!cfg || cfg->mode == AEGISX_MODE_OFF)
        return 0;
    uid = (__u32)bpf_get_current_uid_gid();
    if (uid < cfg->min_uid)
        return 0;
    if (BPF_CORE_READ_INTO(&file, bprm, file) || !file)
        return 0;
    if (BPF_CORE_READ_INTO(&dname, file, f_path.dentry, d_name.name) || !dname)
        return 0;
    bpf_probe_read_kernel_str(name, sizeof(name), dname);
    bpf_get_current_comm(comm, sizeof(comm));

    if (prefix(name, "memfd:", 6) && !memfd_allowed(comm))
        reason = AEGISX_REASON_MEMFD;
    else if (on_dev_shm(file))
        reason = AEGISX_REASON_SHM;
    else if (is_shell(name) && stdio_is_network())
        reason = AEGISX_REASON_SHELL_SOCKET;
    else if (is_shell(name) && BPF_CORE_READ(bprm, argc) == 1 && stdin_is_pipe())
        reason = AEGISX_REASON_SHELL_PIPE; /* `… | sh`: note it, never refuse */
    if (!reason)
        return 0;

    deny = cfg->mode == AEGISX_MODE_ENFORCE && reason != AEGISX_REASON_SHELL_PIPE;
    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (event) {
        const char *filename = NULL;
        __builtin_memset(event, 0, sizeof(*event));
        event->pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
        event->uid = uid;
        event->reason = reason;
        event->denied = deny;
        __builtin_memcpy(event->comm, comm, sizeof(event->comm));
        __builtin_memcpy(event->name, name, sizeof(event->name));
        if (!BPF_CORE_READ_INTO(&filename, bprm, filename) && filename)
            bpf_probe_read_kernel_str(event->filename, sizeof(event->filename), filename);
        bpf_ringbuf_submit(event, 0);
    }
    return deny ? -EPERM : 0;
}
