#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "process_lifecycle.h"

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

static __always_inline struct aegisx_lifecycle_record *reserve_record(void)
{
    struct aegisx_lifecycle_record *record;

    record = bpf_ringbuf_reserve(&events, sizeof(*record), 0);
    if (!record)
        increment_counter(&lost_records);
    return record;
}

static __always_inline bool fill_identity(
    struct aegisx_lifecycle_record *record,
    struct task_struct *task,
    __u32 kind)
{
    const struct cred *credentials;

    record->pid = BPF_CORE_READ(task, pid);
    record->tgid = BPF_CORE_READ(task, tgid);
    if (record->pid == 0 || record->pid != record->tgid)
        return false;

    record->kind = kind;
    record->event_boottime_ns = bpf_ktime_get_boot_ns();
    record->process_start_boottime_ns = BPF_CORE_READ(task, start_boottime);
    record->parent_tgid = BPF_CORE_READ(task, real_parent, tgid);
    credentials = BPF_CORE_READ(task, real_cred);
    record->uid = BPF_CORE_READ(credentials, uid.val);
    record->exit_code = 0;
    record->signal = 0;
    record->reserved = 0;
    record->cmdline_len = 0;
    __builtin_memset(record->executable, 0, sizeof(record->executable));
    __builtin_memset(record->cmdline, 0, sizeof(record->cmdline));
    BPF_CORE_READ_STR_INTO(&record->comm, task, comm);
    return true;
}

/* Copy the exec argv block from the new process's mm->arg_start..arg_end — the
 * same contiguous region /proc/pid/cmdline exposes, laid out as NUL-separated
 * argument strings. It is populated by the time sched_process_exec fires, so a
 * single bounded user read captures argv reliably (bprm->p is already stale by
 * this hook). Best effort: on any failure the buffer stays zeroed. */
static __always_inline void capture_cmdline(
    struct aegisx_lifecycle_record *record,
    struct task_struct *task)
{
    struct mm_struct *mm = NULL;
    unsigned long arg_start = 0, arg_end = 0, len = 0;

    if (BPF_CORE_READ_INTO(&mm, task, mm) || !mm)
        return;
    if (BPF_CORE_READ_INTO(&arg_start, mm, arg_start) ||
        BPF_CORE_READ_INTO(&arg_end, mm, arg_end))
        return;
    if (arg_start == 0 || arg_end <= arg_start)
        return;
    len = arg_end - arg_start;
    if (len > sizeof(record->cmdline))
        len = sizeof(record->cmdline);
    if (bpf_probe_read_user(record->cmdline, len, (const void *)arg_start))
        return;
    record->cmdline_len = (__u32)len;
}

static __always_inline int submit_record(
    struct task_struct *task,
    __u32 kind,
    struct linux_binprm *binary,
    __s32 raw_exit_code)
{
    __u32 pid = BPF_CORE_READ(task, pid);
    __u32 tgid = BPF_CORE_READ(task, tgid);
    struct aegisx_lifecycle_record *record;
    const char *executable = binary ? BPF_CORE_READ(binary, filename) : NULL;

    if (pid == 0 || pid != tgid)
        return 0;
    record = reserve_record();
    if (!record)
        return 0;
    if (!fill_identity(record, task, kind)) {
        bpf_ringbuf_discard(record, 0);
        return 0;
    }
    if (executable)
        bpf_probe_read_kernel_str(
            record->executable,
            sizeof(record->executable),
            executable);
    if (kind == AEGISX_PROCESS_EXEC)
        capture_cmdline(record, task);
    if (kind == AEGISX_PROCESS_EXIT) {
        record->exit_code = (raw_exit_code >> 8) & 0xff;
        record->signal = raw_exit_code & 0x7f;
    }
    increment_counter(&produced_records);
    bpf_ringbuf_submit(record, 0);
    return 0;
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(
    aegisx_process_fork,
    struct task_struct *parent,
    struct task_struct *child)
{
    (void)parent;
    return submit_record(child, AEGISX_PROCESS_FORK, NULL, 0);
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(
    aegisx_process_exec,
    struct task_struct *task,
    pid_t old_pid,
    struct linux_binprm *binary)
{
    (void)old_pid;
    return submit_record(task, AEGISX_PROCESS_EXEC, binary, 0);
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(aegisx_process_exit, struct task_struct *task)
{
    __s32 raw_exit_code = BPF_CORE_READ(task, exit_code);

    return submit_record(task, AEGISX_PROCESS_EXIT, NULL, raw_exit_code);
}
