#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "file_writes.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1024 * 1024);
} file_write_events SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct aegisx_file_write_scope);
} file_write_scope SEC(".maps");
/* selected positive calls, produced, ring lost, checked-read errors, limit suppressed */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 5);
    __type(key, __u32);
    __type(value, __u64);
} file_write_counters SEC(".maps");

static __always_inline void count(__u32 key)
{
    __u64 *value = bpf_map_lookup_elem(&file_write_counters, &key);
    if (value)
        __sync_fetch_and_add(value, 1);
}

SEC("fexit/vfs_write")
int BPF_PROG(aegisx_file_write_return, struct file *file,
             const char *buffer, size_t requested, loff_t *position, ssize_t returned)
{
    __u32 zero = 0;
    struct aegisx_file_write_scope *scope;
    struct task_struct *task, *leader = NULL;
    struct inode *inode = NULL;
    struct super_block *super = NULL;
    struct file_system_type *driver = NULL;
    const char *driver_name = NULL;
    char name[6] = {};
    long name_size;
    struct aegisx_file_write value = {};
    struct aegisx_file_write *event;
    __u64 *selected;
    __u64 ids = bpf_get_current_pid_tgid();
    __u32 dev = 0;
    __u16 mode = 0;
    unsigned long ino = 0, magic = 0;
    (void)buffer;
    (void)position;
    if (returned <= 0)
        return 0;
    scope = bpf_map_lookup_elem(&file_write_scope, &zero);
    if (!scope || !scope->tgid || !scope->leader_start_ns || scope->reserved ||
        scope->tgid != ids >> 32)
        return 0;
    task = (struct task_struct *)bpf_get_current_task_btf();
    if (BPF_CORE_READ_INTO(&leader, task, group_leader) || !leader ||
        BPF_CORE_READ_INTO(&value.leader_start_ns, leader, start_boottime)) {
        count(3);
        return 0;
    }
    if (value.leader_start_ns != scope->leader_start_ns)
        return 0;
    selected = bpf_map_lookup_elem(&file_write_counters, &zero);
    if (!selected)
        return 0;
    if (__sync_fetch_and_add(selected, 1) >= AEGISX_FILE_WRITE_LIMIT) {
        count(4);
        return 0;
    }
    if ((__u64)returned > requested || !file ||
        BPF_CORE_READ_INTO(&value.task_start_ns, task, start_boottime) ||
        BPF_CORE_READ_INTO(&inode, file, f_inode) || !inode ||
        BPF_CORE_READ_INTO(&super, inode, i_sb) || !super ||
        BPF_CORE_READ_INTO(&mode, inode, i_mode) ||
        BPF_CORE_READ_INTO(&ino, inode, i_ino) ||
        BPF_CORE_READ_INTO(&value.inode_generation, inode, i_generation) ||
        BPF_CORE_READ_INTO(&dev, super, s_dev) ||
        BPF_CORE_READ_INTO(&value.filesystem_uuid, super, s_uuid.b) ||
        BPF_CORE_READ_INTO(&driver, super, s_type) || !driver ||
        BPF_CORE_READ_INTO(&driver_name, driver, name) || !driver_name ||
        BPF_CORE_READ_INTO(&magic, super, s_magic)) {
        count(3);
        return 0;
    }
    if ((mode & 0170000) != 0100000)
        return 0;
    name_size = bpf_probe_read_kernel_str(name, sizeof(name), driver_name);
    if (name_size < 0) {
        count(3);
        return 0;
    }
    /* Six bytes distinguish exact "ext4" from longer/truncated lookalikes. */
    value.filesystem_driver = name_size == 5 && name[0] == 'e' &&
        name[1] == 'x' && name[2] == 't' && name[3] == '4' && name[4] == 0 ? 1 : 2;
    value.observed_ns = bpf_ktime_get_boot_ns();
    value.written_bytes = returned;
    value.inode = ino;
    value.filesystem_magic = magic;
    value.tgid = ids >> 32;
    value.tid = (__u32)ids;
    value.dev_major = dev >> 20;
    value.dev_minor = dev & ((1U << 20) - 1);
    value.file_type = mode & 0170000;
    value.version = 2;
    event = bpf_ringbuf_reserve(&file_write_events, sizeof(value), 0);
    if (!event) {
        count(2);
        return 0;
    }
    __builtin_memcpy(event, &value, sizeof(value));
    count(1);
    bpf_ringbuf_submit(event, 0);
    return 0;
}
