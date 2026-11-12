#ifndef AEGISX_FILE_WRITES_H
#define AEGISX_FILE_WRITES_H

#define AEGISX_FILE_WRITE_LIMIT 1024

struct aegisx_file_write_scope {
    __u64 leader_start_ns;
    __u32 tgid;
    __u32 reserved;
};

struct aegisx_file_write {
    __u64 observed_ns;
    __u64 leader_start_ns;
    __u64 task_start_ns;
    __u64 written_bytes;
    __u64 inode;
    __u64 filesystem_magic;
    __u32 tgid;
    __u32 tid;
    __u32 dev_major;
    __u32 dev_minor;
    __u32 inode_generation;
    __u32 file_type;
    __u32 version;
    __u32 reserved;
};

_Static_assert(sizeof(struct aegisx_file_write) == 80, "file-write ABI");
#endif
