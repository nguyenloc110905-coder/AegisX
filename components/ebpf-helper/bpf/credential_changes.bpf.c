#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "credential_changes.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct task_key {
    __u32 tgid, tid;
    __u64 start_ns;
};

struct pending_change {
    struct aegisx_credential_record record;
    __u32 poisoned;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, AEGISX_CREDENTIAL_PENDING_MAX);
    __type(key, struct task_key);
    __type(value, struct pending_change);
} pending SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, AEGISX_CREDENTIAL_RING_BYTES);
} events SEC(".maps");

#define COUNTER(name) struct { \
    __uint(type, BPF_MAP_TYPE_ARRAY); \
    __uint(max_entries, 1); \
    __type(key, __u32); \
    __type(value, __u64); \
} name SEC(".maps")

COUNTER(produced_records);
COUNTER(lost_records);
COUNTER(capture_errors);

static __always_inline void increment(void *map)
{
    __u32 zero = 0;
    __u64 *counter = bpf_map_lookup_elem(map, &zero);
    if (counter)
        __sync_fetch_and_add(counter, 1);
}

static __always_inline int identity(struct task_struct *task, struct task_key *key,
                                   __u64 *leader_start)
{
    struct task_struct *leader = NULL;
    if (BPF_CORE_READ_INTO(&key->tgid, task, tgid) ||
        BPF_CORE_READ_INTO(&key->tid, task, pid) ||
        BPF_CORE_READ_INTO(&key->start_ns, task, start_boottime) ||
        BPF_CORE_READ_INTO(&leader, task, group_leader) || !leader ||
        BPF_CORE_READ_INTO(leader_start, leader, start_boottime))
        return -1;
    return key->tgid > 0 && key->tid > 0 ? 0 : -1;
}

static __always_inline int snapshot(struct task_struct *task,
                                   struct aegisx_credential_snapshot *out)
{
    const struct cred *cred = NULL;
    struct user_namespace *ns = NULL;
    /* Read failures must never silently turn into root-valued scalar evidence. */
    if (BPF_CORE_READ_INTO(&cred, task, real_cred) || !cred ||
        BPF_CORE_READ_INTO(&out->ruid, cred, uid.val) ||
        BPF_CORE_READ_INTO(&out->euid, cred, euid.val) ||
        BPF_CORE_READ_INTO(&out->suid, cred, suid.val) ||
        BPF_CORE_READ_INTO(&out->fsuid, cred, fsuid.val) ||
        BPF_CORE_READ_INTO(&out->rgid, cred, gid.val) ||
        BPF_CORE_READ_INTO(&out->egid, cred, egid.val) ||
        BPF_CORE_READ_INTO(&out->sgid, cred, sgid.val) ||
        BPF_CORE_READ_INTO(&out->fsgid, cred, fsgid.val) ||
        BPF_CORE_READ_INTO(&ns, cred, user_ns) || !ns ||
        BPF_CORE_READ_INTO(&out->user_namespace_inum, ns, ns.inum) ||
        BPF_CORE_READ_INTO(&out->user_namespace_level, ns, level) ||
        !out->user_namespace_inum)
        return -1;
    return 0;
}

static __always_inline bool changed(const struct aegisx_credential_snapshot *a,
                                    const struct aegisx_credential_snapshot *b)
{
    return a->ruid != b->ruid || a->euid != b->euid || a->suid != b->suid ||
           a->fsuid != b->fsuid || a->rgid != b->rgid || a->egid != b->egid ||
           a->sgid != b->sgid || a->fsgid != b->fsgid ||
           a->user_namespace_inum != b->user_namespace_inum ||
           a->user_namespace_level != b->user_namespace_level;
}

SEC("fentry/commit_creds")
int BPF_PROG(aegisx_credential_entry, struct cred *new_cred)
{
    struct task_struct *task = bpf_get_current_task_btf();
    struct task_key key = {};
    struct pending_change value = {};
    struct pending_change *occupied;
    (void)new_cred;

    value.record.entry_ns = bpf_ktime_get_boot_ns();
    if (identity(task, &key, &value.record.leader_start_ns))
        goto error;
    occupied = bpf_map_lookup_elem(&pending, &key);
    if (occupied) {
        /* Never overwrite a still-live entry and accidentally pair it later. */
        occupied->poisoned = 1;
        goto error;
    }
    value.record.kind = 4;
    value.record.tgid = key.tgid;
    value.record.tid = key.tid;
    value.record.task_start_ns = key.start_ns;
    if (snapshot(task, &value.record.before) ||
        bpf_map_update_elem(&pending, &key, &value, BPF_NOEXIST))
        goto error;
    return 0;
error:
    increment(&capture_errors);
    return 0;
}

SEC("fexit/commit_creds")
int BPF_PROG(aegisx_credential_return, struct cred *new_cred, int ret)
{
    struct task_struct *task = bpf_get_current_task_btf();
    struct task_key key = {};
    __u64 leader_start = 0;
    struct pending_change *value;
    struct aegisx_credential_record record = {};
    struct aegisx_credential_record *out;
    (void)new_cred;

    if (identity(task, &key, &leader_start))
        goto error;
    value = bpf_map_lookup_elem(&pending, &key);
    if (!value) {
        /* Also covers calls already in flight when fentry was attached. */
        goto error;
    }
    if (value->poisoned || value->record.leader_start_ns != leader_start) {
        bpf_map_delete_elem(&pending, &key);
        goto error;
    }
    record = value->record;
    bpf_map_delete_elem(&pending, &key);
    record.return_ns = bpf_ktime_get_boot_ns();
    if (ret || record.entry_ns > record.return_ns ||
        record.task_start_ns > record.entry_ns ||
        record.leader_start_ns > record.entry_ns || snapshot(task, &record.after))
        goto error;
    if (!changed(&record.before, &record.after))
        return 0;
    out = bpf_ringbuf_reserve(&events, sizeof(*out), 0);
    if (!out) {
        increment(&lost_records);
        return 0;
    }
    *out = record;
    increment(&produced_records);
    bpf_ringbuf_submit(out, 0);
    return 0;
error:
    increment(&capture_errors);
    return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(aegisx_credential_cleanup, struct task_struct *task)
{
    struct task_key key = {};
    __u64 leader_start = 0;
    if (identity(task, &key, &leader_start)) {
        increment(&capture_errors);
        return 0;
    }
    if (bpf_map_lookup_elem(&pending, &key)) {
        bpf_map_delete_elem(&pending, &key);
        increment(&capture_errors);
    }
    return 0;
}
