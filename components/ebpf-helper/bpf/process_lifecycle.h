#ifndef AEGISX_PROCESS_LIFECYCLE_H
#define AEGISX_PROCESS_LIFECYCLE_H

#define AEGISX_COMM_BYTES 16
#define AEGISX_EXECUTABLE_BYTES 256
#define AEGISX_CMDLINE_BYTES 256
#define AEGISX_DEFAULT_RING_BYTES (8 * 1024 * 1024)

enum aegisx_lifecycle_kind {
    AEGISX_PROCESS_FORK = 1,
    AEGISX_PROCESS_EXEC = 2,
    AEGISX_PROCESS_EXIT = 3,
};

struct aegisx_lifecycle_record {
    __u64 event_boottime_ns;
    __u64 process_start_boottime_ns;
    __u32 kind;
    __u32 pid;
    __u32 tgid;
    __u32 parent_tgid;
    __u32 uid;
    __s32 exit_code;
    __s32 signal;
    __u32 reserved;
    char comm[AEGISX_COMM_BYTES];
    char executable[AEGISX_EXECUTABLE_BYTES];
    /* Raw exec argv block copied in-kernel from the new process's
     * mm->arg_start..arg_end at sched_process_exec (same region /proc/pid/cmdline
     * exposes), so argv rides with the exec event instead of depending on a racy
     * post-exec /proc read. cmdline_len is the valid byte count; userspace splits
     * that prefix on NUL. Zeroed for fork/exit and when the read fails. */
    __u32 cmdline_len;
    char cmdline[AEGISX_CMDLINE_BYTES];
};

_Static_assert(sizeof(struct aegisx_lifecycle_record) == 584, "record ABI changed");

#endif
