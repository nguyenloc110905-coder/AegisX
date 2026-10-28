#ifndef AEGISX_CREDENTIAL_CHANGES_H
#define AEGISX_CREDENTIAL_CHANGES_H

#define AEGISX_CREDENTIAL_RING_BYTES (1024 * 1024)
#define AEGISX_CREDENTIAL_PENDING_MAX 8192

struct aegisx_credential_snapshot {
    __u32 ruid, euid, suid, fsuid;
    __u32 rgid, egid, sgid, fsgid;
    __u32 user_namespace_inum, user_namespace_level;
};

struct aegisx_credential_record {
    __u64 entry_ns, return_ns, leader_start_ns, task_start_ns;
    __u32 kind, tgid, tid, reserved;
    struct aegisx_credential_snapshot before, after;
};

_Static_assert(sizeof(struct aegisx_credential_snapshot) == 40, "credential snapshot ABI");
_Static_assert(sizeof(struct aegisx_credential_record) == 128, "credential record ABI");

#endif
