/* Shared between the BPF program and the Rust guard: keep the layouts in sync. */
#ifndef AEGISX_EXEC_GUARD_H
#define AEGISX_EXEC_GUARD_H

#define AEGISX_MODE_OFF 0
#define AEGISX_MODE_AUDIT 1
#define AEGISX_MODE_ENFORCE 2

#define AEGISX_REASON_SHELL_SOCKET 1
#define AEGISX_REASON_MEMFD 2
#define AEGISX_REASON_SHM 3
#define AEGISX_REASON_SHELL_PIPE 4 /* observation only: never denied */

#define AEGISX_NAME_LEN 32
#define AEGISX_FILENAME_LEN 256

struct aegisx_guard_config {
    __u32 mode;
    __u32 min_uid;
};

struct aegisx_guard_event {
    __u32 pid;
    __u32 uid;
    __u32 reason;
    __u32 denied;
    char comm[16];
    char name[AEGISX_NAME_LEN];
    char filename[AEGISX_FILENAME_LEN];
};

#endif
