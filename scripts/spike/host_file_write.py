#!/usr/bin/env python3
"""Throwaway L0: prepare only; NEVER loads BPF or changes privileges.

Generated files stay in two private sandboxes. Native execution is a separate
manual step. Host-pinned offsets avoid auto-loader auxiliary BPF programs.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shlex
import shutil
import stat
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
REV = "62d1ec491d1daa71f6a88dcd4a2498e7ce04c5ec"
PREFIX = ".aegisx-write-spike-"
HASHES = {
    "file_writes.bpf.c": "1abf8134756a056290dc449b3cc2af812e7f7e508162192b92e082fdc90c0e66",
    "file_writes.h": "ab1e8a81aef3ccea076bae7cf833e0c770a56942e6e8d3be81d6ed62b9094b05",
}


def run(args, **kwargs):
    return subprocess.run(args, check=True, timeout=30, **kwargs)


def source(name):
    data = run(["git", "-C", str(REPO), "show",
                f"{REV}:components/ebpf-helper/bpf/{name}"], capture_output=True).stdout
    if hashlib.sha256(data).hexdigest() != HASHES[name]:
        raise ValueError("upstream source digest mismatch")
    return data.decode()


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise ValueError("source transformation is not unique")
    return text.replace(old, new, 1)


def fstype(path):
    return run(["findmnt", "-n", "-o", "FSTYPE", "-T", str(path)],
               capture_output=True, text=True).stdout.strip()


def prepare(parent):
    if os.getuid() == 0 or platform.machine() != "x86_64":
        raise ValueError("prepare requires ordinary x86_64 user")
    caps = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines()
                if line.startswith(("CapEff:", "CapPrm:")))
    if any(int(value.strip(), 16) for value in caps.values()):
        raise ValueError("prepare must run without permitted/effective capabilities")
    parent = Path(parent).resolve(strict=True)
    if fstype("/tmp") != "tmpfs" or fstype(parent) != "btrfs":
        raise ValueError("requires /tmp=tmpfs and --btrfs-parent on Btrfs")
    roots = []
    try:
        roots.append(Path(tempfile.mkdtemp(prefix=PREFIX, dir="/tmp")))
        roots.append(Path(tempfile.mkdtemp(prefix=PREFIX, dir=parent)))
        tmp, work = roots
        build_env = dict(os.environ, TMPDIR=str(work))
        for root in roots:
            (root / "data").mkdir(mode=0o700)
            (root / "negative").mkdir(mode=0o700)
        c, h = source("file_writes.bpf.c"), source("file_writes.h")
        # Only scope/host-offset adaptation; the upstream metadata reads stay intact.
        h = replace_once(h, "    __u32 reserved;\n};", "    __u32 reserved;\n"
                         "    __u32 dir_fds[2];\n};")
        c = replace_once(c, '#include "file_writes.h"', '#include "file_writes.h"\n'
                         '// HOST-PINNED, NOT CO-RE: exact BTF digest checked before load.\n'
                         '#undef BPF_CORE_READ_INTO\n'
                         '#define BPF_CORE_READ_INTO BPF_PROBE_READ_INTO')
        filter_code = r'''
/* Direct-child directory membership only, not recursive pathname containment.
 * Checked before counters/ring submission. TGID remains alive for this load.
 * No lifecycle program and no start-time discovery program is loaded.
 */
static __always_inline int in_sandbox(struct file *file,
                                     struct aegisx_file_write_scope *scope)
{
    struct dentry *d = NULL, *parent = NULL;
    struct inode *inode = NULL;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    struct files_struct *files = NULL;
    struct fdtable *table = NULL;
    struct file **fds = NULL, *anchor = NULL;
    struct inode *expected = NULL;
    __u32 max_fds = 0;
    if (!file || BPF_CORE_READ_INTO(&d, file, f_path.dentry) || !d ||
        BPF_CORE_READ_INTO(&parent, d, d_parent) || !parent ||
        BPF_CORE_READ_INTO(&inode, parent, d_inode) || !inode ||
        BPF_CORE_READ_INTO(&files, task, files) || !files ||
        BPF_CORE_READ_INTO(&table, files, fdt) || !table ||
        BPF_CORE_READ_INTO(&fds, table, fd) || !fds ||
        BPF_CORE_READ_INTO(&max_fds, table, max_fds))
        return 0;
    #pragma unroll
    for (int i = 0; i < 2; i++) {
        __u32 fd = scope->dir_fds[i];
        if (fd >= max_fds || fd >= 1024)
            continue;
        if (bpf_probe_read_kernel(&anchor, sizeof(anchor), fds + fd) || !anchor ||
            BPF_CORE_READ_INTO(&expected, anchor, f_inode) || !expected)
            continue;
        /* Kernel pointers are compared internally, NEVER exported. This avoids
         * assuming Btrfs stat.st_dev equals superblock.s_dev while testing it. */
        if (expected == inode)
            return 1;
    }
    return 0;
}
'''
        c = replace_once(c, 'SEC("fexit/vfs_write")', filter_code + '\nSEC("fexit/vfs_write")')
        c = replace_once(c, "!scope->tgid || !scope->leader_start_ns || scope->reserved",
                         "!scope->tgid || scope->reserved")
        c = replace_once(c, "    task = (struct task_struct *)bpf_get_current_task_btf();",
                         "    if (!in_sandbox(file, scope))\n        return 0;\n"
                         "    task = (struct task_struct *)bpf_get_current_task_btf();")
        c = replace_once(c, "    if (value.leader_start_ns != scope->leader_start_ns)\n"
                         "        return 0;\n", "")
        (work / "file_writes.h").write_text(h)
        (work / "file_write.bpf.c").write_text(c)
        with (work / "vmlinux.h").open("wb") as output:
            run(["bpftool", "btf", "dump", "file", "/sys/kernel/btf/vmlinux", "format", "c"], stdout=output, env=build_env)
        run(["clang", "-g", "-O2", "-target", "bpf", "-D__TARGET_ARCH_x86",
             "-DBPF_NO_PRESERVE_ACCESS_INDEX", "-I", str(work), "-c",
             str(work / "file_write.bpf.c"), "-o", str(work / "file_write.bpf.o")], env=build_env)
        btf_hash = hashlib.sha256(Path("/sys/kernel/btf/vmlinux").read_bytes()).hexdigest()
        obj_hash = hashlib.sha256((work / "file_write.bpf.o").read_bytes()).hexdigest()
        (work / "spike_build.h").write_text(
            f'#define EXPECTED_BTF "{btf_hash}"\n#define EXPECTED_OBJ "{obj_hash}"\n')
        flags = shlex.split(run(["pkg-config", "--cflags", "--libs", "libbpf", "libelf", "openssl"],
                                capture_output=True, text=True).stdout)
        run(["cc", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-I", str(work),
             str(HERE / "host_file_write.c"), "-o", str(work / "probe"), *flags], env=build_env)
        manifest = {"upstream": REV, "btf_sha256": btf_hash, "object_sha256": obj_hash,
                    "tmp_root": str(tmp), "btrfs_root": str(work), "uid": os.getuid(),
                    "gid": os.getgid(), "roots": [[p.stat().st_dev, p.stat().st_ino] for p in roots]}
        (work / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        print("PREPARED_ONLY: no BPF load/attach; no privilege changes")
        print("TMP_ROOT=" + shlex.quote(str(tmp)))
        print("BTRFS_ROOT=" + shlex.quote(str(work)))
        print("BINARY_SHA256=" + hashlib.sha256((work / "probe").read_bytes()).hexdigest())
        print("REVIEW_GENERATED_BPF=" + shlex.quote(str(work / "file_write.bpf.c")))
        print("MANUAL_RUN_ARGUMENTS=" + shlex.join([str(work / "probe"), str(tmp), str(work)]))
        return manifest
    except BaseException:
        for root in reversed(roots):
            shutil.rmtree(root)
        raise


def discard(path):
    work = Path(path).absolute()
    if work.is_symlink() or not work.name.startswith(PREFIX):
        raise ValueError("not a prepared sandbox")
    m = json.loads((work / "manifest.json").read_text())
    roots = [Path(m["tmp_root"]), work]
    if m["btrfs_root"] != str(work) or m["uid"] != os.getuid():
        raise ValueError("manifest ownership mismatch")
    for p, identity in zip(roots, m["roots"], strict=True):
        s = p.lstat()
        if (not p.name.startswith(PREFIX) or not stat.S_ISDIR(s.st_mode)
                or s.st_uid != os.getuid() or stat.S_IMODE(s.st_mode) != 0o700
                or [s.st_dev, s.st_ino] != identity):
            raise ValueError("sandbox identity mismatch; cleanup refused")
    for p in roots:
        shutil.rmtree(p)
    print("DISCARDED: both verified sandboxes removed; no BPF operation")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--prepare", action="store_true")
    group.add_argument("--discard", metavar="BTRFS_ROOT")
    parser.add_argument("--btrfs-parent", default=str(Path.home()))
    args = parser.parse_args()
    if args.prepare:
        prepare(args.btrfs_parent)
    else:
        discard(args.discard)
