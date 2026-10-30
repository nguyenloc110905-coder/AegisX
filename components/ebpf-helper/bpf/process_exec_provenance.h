#ifndef AEGISX_PROCESS_EXEC_PROVENANCE_H
#define AEGISX_PROCESS_EXEC_PROVENANCE_H
#include "process_lifecycle.h"

struct aegisx_exec_provenance {
    __u32 version;
    __u32 state;
    __u32 reason;
    __u32 dev_major;
    __u32 dev_minor;
    __u32 file_type;
    __u64 inode;
    __u64 link_count;
    __u64 filesystem_magic;
    __u64 reserved[2];
};
struct aegisx_observed_lifecycle {
    struct aegisx_lifecycle_record lifecycle;
    struct aegisx_exec_provenance provenance;
};
_Static_assert(sizeof(struct aegisx_exec_provenance) == 64, "provenance extension ABI");
_Static_assert(sizeof(struct aegisx_observed_lifecycle) == 384, "enriched ABI");
#endif
