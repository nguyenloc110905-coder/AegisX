#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "process_exec_provenance.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, AEGISX_DEFAULT_RING_BYTES);
} events SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} lost_records SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} produced_records SEC(".maps");

static __always_inline void increment_counter(void *map)
{
    __u32 key = 0;
    __u64 *counter = bpf_map_lookup_elem(map, &key);
    if (counter)
        __sync_fetch_and_add(counter, 1);
}

/* See process_lifecycle.bpf.c: capture the exec argv block in-kernel from the new
 * process's mm->arg_start..arg_end so argv does not depend on a racy post-exec
 * /proc read. The record is already zeroed by the caller's memset. */
static __always_inline void capture_cmdline(
    struct aegisx_lifecycle_record *record, struct task_struct *task)
{
    struct mm_struct *mm = NULL;
    unsigned long arg_start = 0, arg_end = 0, len = 0;
    if (BPF_CORE_READ_INTO(&mm, task, mm) || !mm)
        return;
    if (BPF_CORE_READ_INTO(&arg_start, mm, arg_start) ||
        BPF_CORE_READ_INTO(&arg_end, mm, arg_end))
        return;
    if (arg_end <= arg_start)
        return;
    len = arg_end - arg_start;
    if (len > sizeof(record->cmdline))
        len = sizeof(record->cmdline);
    if (bpf_probe_read_user(record->cmdline, len, (const void *)arg_start)) {
        __builtin_memset(record->cmdline, 0, sizeof(record->cmdline));
        return;
    }
    record->cmdline_len = (__u32)len;
}

static __always_inline void capture_file(
    struct aegisx_exec_provenance *result, struct linux_binprm *binary)
{
    struct file *file = NULL;
    struct inode *inode = NULL;
    struct super_block *super = NULL;
    __u32 device = 0, links = 0;
    __u16 mode = 0;
    unsigned long number = 0, magic = 0;
    result->version = 2;
    result->state = 2;
    result->reason = 1;
    if (BPF_CORE_READ_INTO(&file, binary, file))
        return;
    if (!file) {
        result->reason = 2;
        return;
    }
    if (BPF_CORE_READ_INTO(&inode, file, f_inode))
        return;
    if (!inode) {
        result->reason = 2;
        return;
    }
    if (BPF_CORE_READ_INTO(&super, inode, i_sb))
        return;
    if (!super) {
        result->reason = 2;
        return;
    }
    if (BPF_CORE_READ_INTO(&device, super, s_dev) ||
        BPF_CORE_READ_INTO(&number, inode, i_ino) ||
        BPF_CORE_READ_INTO(&mode, inode, i_mode) ||
        BPF_CORE_READ_INTO(&links, inode, i_nlink) ||
        BPF_CORE_READ_INTO(&magic, super, s_magic))
        return;
    /* Publish only after every checked read succeeded. No partial scalar data. */
    result->dev_major = device >> 20;
    result->dev_minor = device & ((1U << 20) - 1);
    result->inode = number;
    result->file_type = mode & 0170000;
    result->link_count = links;
    result->filesystem_magic = magic;
    result->reason = 0;
    result->state = 1;
}

static __always_inline int submit_record(
    struct task_struct *task, __u32 kind, struct linux_binprm *binary, __s32 raw_exit)
{
    __u32 pid = BPF_CORE_READ(task, pid);
    __u32 tgid = BPF_CORE_READ(task, tgid);
    struct aegisx_observed_lifecycle *observed;
    struct aegisx_lifecycle_record *record;
    const struct cred *credentials;
    if (!pid || pid != tgid)
        return 0;
    observed = bpf_ringbuf_reserve(&events, sizeof(*observed), 0);
    if (!observed) {
        increment_counter(&lost_records);
        return 0;
    }
    __builtin_memset(observed, 0, sizeof(*observed));
    record = &observed->lifecycle;
    record->pid = pid;
    record->tgid = tgid;
    record->kind = kind;
    record->event_boottime_ns = bpf_ktime_get_boot_ns();
    record->process_start_boottime_ns = BPF_CORE_READ(task, start_boottime);
    record->parent_tgid = BPF_CORE_READ(task, real_parent, tgid);
    credentials = BPF_CORE_READ(task, real_cred);
    record->uid = BPF_CORE_READ(credentials, uid.val);
    BPF_CORE_READ_STR_INTO(&record->comm, task, comm);
    if (kind == AEGISX_PROCESS_EXEC) {
        const char *filename = BPF_CORE_READ(binary, filename);
        if (filename)
            bpf_probe_read_kernel_str(record->executable, sizeof(record->executable), filename);
        capture_cmdline(record, task);
        capture_file(&observed->provenance, binary);
    }
    if (kind == AEGISX_PROCESS_EXIT) {
        record->exit_code = (raw_exit >> 8) & 0xff;
        record->signal = raw_exit & 0x7f;
    }
    increment_counter(&produced_records);
    bpf_ringbuf_submit(observed, 0);
    return 0;
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(aegisx_process_fork, struct task_struct *parent, struct task_struct *child)
{
    (void)parent;
    return submit_record(child, AEGISX_PROCESS_FORK, NULL, 0);
}
SEC("tp_btf/sched_process_exec")
int BPF_PROG(aegisx_process_exec, struct task_struct *task, pid_t old_pid, struct linux_binprm *binary)
{
    (void)old_pid;
    return submit_record(task, AEGISX_PROCESS_EXEC, binary, 0);
}
SEC("tp_btf/sched_process_exit")
int BPF_PROG(aegisx_process_exit, struct task_struct *task)
{
    return submit_record(task, AEGISX_PROCESS_EXIT, NULL, BPF_CORE_READ(task, exit_code));
}
