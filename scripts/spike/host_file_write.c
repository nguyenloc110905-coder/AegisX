/* L0 only. No object auto-loader: exactly ONE BPF_PROG_LOAD syscall.
 * Parent watchdog owns cleanup; child owns every unpinned BPF fd.
 */
#define _GNU_SOURCE
#include <bpf/btf.h>
#include <bpf/libbpf.h>
#include <elf.h>
#include <gelf.h>
#include <libelf.h>
#include <linux/bpf.h>
#include <linux/capability.h>
#include <linux/types.h>
#include <openssl/sha.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>
#include "file_writes.h"
#include "spike_build.h"

static volatile sig_atomic_t interrupted;
static int roots[2] = {-1, -1};
static const char *root_paths[2];
static void on_signal(int sig) { (void)sig; interrupted = 1; }
static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}
static int raw_bpf(int cmd, union bpf_attr *a) {
    return syscall(SYS_bpf, cmd, a, sizeof(*a));
}
static int drop_caps(void) {
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2] = {{0}, {0}};
    return syscall(SYS_capset, &h, d) || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
}
static int check_caps(void) {
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2] = {{0}, {0}};
    if (syscall(SYS_capget, &h, d)) return -1;
    uint64_t want = (1ULL << CAP_BPF) | (1ULL << CAP_PERFMON);
    uint64_t effective = ((uint64_t)d[1].effective << 32) | d[0].effective;
    uint64_t permitted = ((uint64_t)d[1].permitted << 32) | d[0].permitted;
    if (getuid() == 0 || geteuid() == 0 || effective != want || permitted != want) {
        fprintf(stderr, "BLOCKED: ordinary UID + exactly CAP_BPF,CAP_PERFMON required\n");
        return -1;
    }
    return 0;
}
static void *read_blob(int fd, size_t *n) {
    size_t cap = 32 * 1024 * 1024;
    unsigned char *p = malloc(cap);
    if (!p) return NULL;
    *n = 0;
    while (*n < cap) {
        ssize_t r = read(fd, p + *n, cap - *n);
        if (r < 0) { free(p); return NULL; }
        if (!r) return p;
        *n += r;
    }
    free(p); errno = EFBIG; return NULL;
}
static int digest_matches(const void *p, size_t n, const char *want) {
    unsigned char hash[SHA256_DIGEST_LENGTH]; char hex[65];
    SHA256(p, n, hash);
    for (int i = 0; i < 32; i++) sprintf(hex + 2*i, "%02x", hash[i]);
    return !strcmp(hex, want);
}
static int btf_target(void) {
    int fd = open("/sys/kernel/btf/vmlinux", O_RDONLY | O_CLOEXEC);
    size_t n; void *blob = fd < 0 ? NULL : read_blob(fd, &n);
    if (fd >= 0) close(fd);
    if (!blob) return -1;
    if (!digest_matches(blob, n, EXPECTED_BTF)) { free(blob); errno = ESTALE; return -1; }
    /* btf__new parses userspace bytes, does not call BPF_BTF_LOAD. */
    struct btf *btf = btf__new(blob, n); free(blob);
    if (libbpf_get_error(btf)) return -1;
    int id = btf__find_by_name_kind(btf, "vfs_write", BTF_KIND_FUNC);
    btf__free(btf); return id;
}
static int create_map(int type, int key, int value, int count) {
    union bpf_attr a = {0};
    a.map_type = type; a.key_size = key; a.value_size = value; a.max_entries = count;
    return raw_bpf(BPF_MAP_CREATE, &a);
}
static int update(int fd, const void *key, const void *value) {
    union bpf_attr a = {0}; a.map_fd = fd;
    a.key = (uintptr_t)key; a.value = (uintptr_t)value;
    return raw_bpf(BPF_MAP_UPDATE_ELEM, &a);
}
/* Resolve only the three known map relocations. No CO-RE relocations or
 * subprograms are supported: prepare pins offsets to this kernel's BTF hash. */
static struct bpf_insn *instructions(const int maps[3], size_t *count) {
    int fd = openat(roots[1], "file_write.bpf.o", O_RDONLY | O_NOFOLLOW);
    size_t bytes; void *blob = fd < 0 ? NULL : read_blob(fd, &bytes);
    if (fd >= 0) close(fd);
    if (!blob) return NULL;
    if (!digest_matches(blob, bytes, EXPECTED_OBJ)) { free(blob); errno = ESTALE; return NULL; }
    Elf *elf = elf_memory(blob, bytes); Elf_Scn *section = NULL, *prog = NULL;
    size_t strings; struct bpf_insn *out = NULL;
    if (!elf || elf_getshdrstrndx(elf, &strings)) goto done;
    while ((section = elf_nextscn(elf, section))) {
        GElf_Shdr sh; if (!gelf_getshdr(section, &sh)) goto done;
        const char *name = elf_strptr(elf, strings, sh.sh_name);
        if (sh.sh_flags & SHF_EXECINSTR && sh.sh_size) {
            if (!name || strcmp(name, "fexit/vfs_write") || prog) goto done;
            prog = section;
        }
    }
    if (!prog) goto done;
    Elf_Data *data = elf_getdata(prog, NULL);
    if (!data || !data->d_size || data->d_size % sizeof(*out) || data->d_size > 1024*1024) goto done;
    *count = data->d_size / sizeof(*out);
    out = malloc(data->d_size); if (!out) goto done;
    memcpy(out, data->d_buf, data->d_size);
    section = NULL;
    while ((section = elf_nextscn(elf, section))) {
        GElf_Shdr sh; if (!gelf_getshdr(section, &sh)) goto bad;
        if (sh.sh_info != elf_ndxscn(prog) || sh.sh_type != SHT_REL) continue;
        Elf_Data *relocs = elf_getdata(section, NULL);
        Elf_Scn *symbols = elf_getscn(elf, sh.sh_link); GElf_Shdr sysh;
        if (!gelf_getshdr(symbols, &sysh) || !sh.sh_entsize) goto bad;
        for (size_t i = 0; i < sh.sh_size / sh.sh_entsize; i++) {
            GElf_Rel rel; GElf_Sym symbol;
            if (!gelf_getrel(relocs, i, &rel) || GELF_R_TYPE(rel.r_info) != R_BPF_64_64 ||
                !gelf_getsym(elf_getdata(symbols, NULL), GELF_R_SYM(rel.r_info), &symbol)) goto bad;
            const char *name = elf_strptr(elf, sysh.sh_link, symbol.st_name);
            const char *names[] = {"file_write_events", "file_write_scope", "file_write_counters"};
            int slot = -1;
            for (int j = 0; j < 3; j++) if (name && !strcmp(name, names[j])) slot = j;
            size_t at = rel.r_offset / sizeof(*out);
            if (slot < 0 || rel.r_offset % sizeof(*out) || at + 1 >= *count ||
                out[at].code != (BPF_LD | BPF_DW | BPF_IMM)) goto bad;
            out[at].src_reg = BPF_PSEUDO_MAP_FD; out[at].imm = maps[slot]; out[at+1].imm = 0;
        }
    }
    goto done;
bad: free(out); out = NULL;
done: if (elf) elf_end(elf); free(blob); return out;
}
struct expected { struct stat st; struct statfs fs; unsigned events; int bad; };
struct results { struct expected file[2]; int unexpected; int phase; };
static int metadata_ok(const struct aegisx_file_write *e, const struct expected *x, unsigned ordinal) {
    return e->dev_major == major(x->st.st_dev) && e->dev_minor == minor(x->st.st_dev) &&
        e->inode == x->st.st_ino && e->filesystem_magic == (unsigned long)x->fs.f_type &&
        e->file_type == S_IFREG && e->filesystem_driver == 2 && e->version == 2 &&
        e->tgid == (unsigned)getpid() && e->leader_start_ns > 0 &&
        e->written_bytes == (ordinal == 1 ? 8U : 4U);
}
static int self_test(void) {
    struct expected x = {0};
    x.st.st_dev = makedev(0, 42); x.st.st_ino = 17; x.fs.f_type = 0x01021994;
    struct aegisx_file_write e = {.dev_major=0, .dev_minor=42, .inode=17,
        .filesystem_magic=0x01021994, .file_type=S_IFREG, .filesystem_driver=2,
        .version=2, .tgid=getpid(), .leader_start_ns=1, .written_bytes=8};
    if (!metadata_ok(&e, &x, 1)) return 1;
    e.dev_minor=43; if (metadata_ok(&e, &x, 1)) return 1; e.dev_minor=42;
    e.inode=18; if (metadata_ok(&e, &x, 1)) return 1; e.inode=17;
    e.filesystem_magic=0x9123683e; if (metadata_ok(&e, &x, 1)) return 1; e.filesystem_magic=0x01021994;
    e.written_bytes=4; if (metadata_ok(&e, &x, 1) || !metadata_ok(&e, &x, 2)) return 1;
    puts("SELF_TEST=PASS metadata_guard rejects wrong device/inode/fs/bytes BPF_loads=0");
    return 0;
}
static int sample(void *ctx, void *data, size_t n) {
    struct results *r = ctx;
    if (n != sizeof(struct aegisx_file_write)) { r->unexpected++; return 0; }
    const struct aegisx_file_write *e = data;
    /* Phase is an oracle label, NOT inferred from the fields being tested.
     * Drain each phase before starting the next filesystem's operations. */
    int slot = r->phase;
    if (slot < 0 || slot > 1) { r->unexpected++; return 0; }
    struct expected *x = &r->file[slot]; x->events++;
    int ok = metadata_ok(e, x, x->events);
    x->bad |= !ok;
    printf("EVENT phase=%s dev=%u:%u inode=%llu fs_magic=0x%llx driver_code=%u bytes=%llu metadata=%s\n",
        slot ? "btrfs" : "tmpfs", e->dev_major, e->dev_minor,
        (unsigned long long)e->inode, (unsigned long long)e->filesystem_magic,
        e->filesystem_driver, (unsigned long long)e->written_bytes, ok ? "PASS" : "FAIL");
    return 0;
}
static int open_fixture(int root, const char *directory, const char *name) {
    int d = openat(root, directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (d < 0) return -1;
    int f = openat(d, name, O_CREAT | O_EXCL | O_RDWR | O_NOFOLLOW, 0600);
    close(d); return f;
}
static int worker(void) {
    int maps[3] = {-1,-1,-1}, prog = -1, link = -1, files[2] = {-1,-1};
    int directories[2] = {-1,-1};
    int rc = 1, attached = 0, reported = 0; struct ring_buffer *ring = NULL;
    struct results results = {0};
    struct aegisx_file_write_scope scope = {.tgid = getpid()};
    unsigned zero = 0; int id = btf_target();
    if (interrupted) goto done;
    if (id <= 0) { perror("BTF mismatch/target lookup"); goto done; }
    for (int i = 0; i < 2; i++) {
        int d = openat(roots[i], "data", O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
        struct stat st; struct statfs fs;
        if (d < 0 || fstat(d, &st) || fstatfs(d, &fs)) { if (d >= 0) close(d); goto done; }
        if ((unsigned long)fs.f_type != (i ? 0x9123683eUL : 0x01021994UL)) goto done;
        directories[i] = d; /* Pinned until after link detaches, never reused. */
        if (d >= 1024) goto done;
        scope.dir_fds[i] = d;
        files[i] = open_fixture(roots[i], "data", "before");
        if (files[i] < 0 || fstat(files[i], &results.file[i].st) || fstatfs(files[i], &results.file[i].fs)) goto done;
        printf("ORACLE fs=%s st_dev=%u:%u inode=%llu fs_magic=0x%lx\n", i ? "btrfs" : "tmpfs",
            major(results.file[i].st.st_dev), minor(results.file[i].st.st_dev),
            (unsigned long long)results.file[i].st.st_ino, (unsigned long)fs.f_type);
    }
    maps[0] = create_map(BPF_MAP_TYPE_RINGBUF, 0, 0, 1024*1024);
    maps[1] = create_map(BPF_MAP_TYPE_ARRAY, 4, sizeof(scope), 1);
    maps[2] = create_map(BPF_MAP_TYPE_ARRAY, 4, 8, 5);
    if (maps[0] < 0 || maps[1] < 0 || maps[2] < 0 || update(maps[1], &zero, &scope)) {
        perror("map create/configure"); goto done;
    }
    size_t count = 0; struct bpf_insn *insns = instructions(maps, &count);
    if (!insns) { fprintf(stderr, "object hash/ELF relocation rejected\n"); goto done; }
    char log[65536] = {0}; const char license[] = "Dual BSD/GPL";
    union bpf_attr a = {0}; a.prog_type = BPF_PROG_TYPE_TRACING;
    a.expected_attach_type = BPF_TRACE_FEXIT; a.attach_btf_id = id;
    a.insn_cnt = count; a.insns = (uintptr_t)insns; a.license = (uintptr_t)license;
    a.log_buf = (uintptr_t)log; a.log_size = sizeof(log); a.log_level = 1;
    prog = raw_bpf(BPF_PROG_LOAD, &a); /* Exactly one attempt, no feature probes. */
    free(insns);
    if (prog < 0) { perror("single BPF_PROG_LOAD"); fprintf(stderr, "%s\n", log); goto done; }
    memset(&a, 0, sizeof(a)); a.raw_tracepoint.prog_fd = prog;
    link = raw_bpf(BPF_RAW_TRACEPOINT_OPEN, &a); /* anonymous tracing link; never pinned */
    if (link < 0) { perror("fexit attach"); goto done; }
    attached = 1;
    ring = ring_buffer__new(maps[0], sample, &results, NULL);
    if (!ring || drop_caps()) goto done;
    puts("ATTACH=PASS programs_loaded=1 hook=fexit/vfs_write capabilities_dropped=yes");
    for (int i = 0; i < 2 && !interrupted; i++) {
        results.phase = i;
        int negative = open_fixture(roots[i], "negative", "ignored");
        if (negative < 0) goto done;
        ssize_t wrote = write(negative, "negative", 8); close(negative);
        if (wrote != 8 || write(files[i], "fixture!", 8) != 8) goto done;
        /* rename itself is NOT a captured operation. The next write tests the same inode. */
        int d = openat(roots[i], "data", O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
        if (d < 0) goto done;
        int renamed = renameat(d, "before", d, "after"); close(d);
        if (renamed || write(files[i], "next", 4) != 4) goto done;
        double until = now() + 0.5;
        while (!interrupted && now() < until) {
            int n = ring_buffer__poll(ring, 50);
            if (n < 0 && n != -EINTR) goto done;
        }
    }
    rc = interrupted ? 130 : 0;
    for (int i = 0; i < 2; i++) {
        unsigned n = results.file[i].events;
        printf("Q1 fs=%s attach=PASS write_capture=%s events=%u expected=2\n", i ? "btrfs" : "tmpfs", n == 2 ? "PASS" : "FAIL", n);
        printf("Q2 fs=%s metadata=%s adapter=UNSUPPORTED_EXT4_ONLY\n", i ? "btrfs" : "tmpfs", n == 2 ? (results.file[i].bad ? "FAIL" : "PASS") : "NOT_MEASURED");
        if (n != 2 || results.file[i].bad) rc = 1;
    }
    reported = 1;
    for (unsigned k = 0; k < 5; k++) {
        uint64_t v = 0; memset(&a, 0, sizeof(a)); a.map_fd = maps[2];
        a.key = (uintptr_t)&k; a.value = (uintptr_t)&v;
        if (raw_bpf(BPF_MAP_LOOKUP_ELEM, &a)) { rc = 1; break; }
        printf("COUNTER index=%u value=%llu\n", k, (unsigned long long)v);
        if ((k == 0 || k == 1) ? v != 4 : v != 0) rc = 1;
    }
    printf("NEGATIVE_CONTROL unexpected_events=%d\n", results.unexpected);
    if (results.unexpected) rc = 1;
done:
    if (!reported) {
        printf("Q1 fs=tmpfs attach=%s write_capture=NOT_MEASURED\n", attached ? "PASS" : "FAIL_OR_BLOCKED");
        printf("Q1 fs=btrfs attach=%s write_capture=NOT_MEASURED\n", attached ? "PASS" : "FAIL_OR_BLOCKED");
        puts("Q2 fs=tmpfs metadata=NOT_MEASURED");
        puts("Q2 fs=btrfs metadata=NOT_MEASURED");
    }
    ring_buffer__free(ring);
    if (link >= 0) close(link);
    if (prog >= 0) close(prog);
    for (int i = 0; i < 3; i++) if (maps[i] >= 0) close(maps[i]);
    for (int i = 0; i < 2; i++) if (files[i] >= 0) close(files[i]);
    for (int i = 0; i < 2; i++) if (directories[i] >= 0) close(directories[i]);
    return rc;
}
static int cleanup(void) {
    const char *build[] = {"vmlinux.h", "file_writes.h", "file_write.bpf.c", "file_write.bpf.o",
        "spike_build.h", "probe", "manifest.json"};
    int failed = 0;
    for (int i = 0; i < 2; i++) {
        const char *dirs[] = {"data", "negative"};
        const char *names[] = {"before", "after", "ignored"};
        for (int j = 0; j < 2; j++) {
            int d = openat(roots[i], dirs[j], O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
            if (d >= 0) {
                for (int k = 0; k < 3; k++) if (unlinkat(d, names[k], 0) && errno != ENOENT) failed = 1;
                close(d);
            }
            if (unlinkat(roots[i], dirs[j], AT_REMOVEDIR) && errno != ENOENT) failed = 1;
        }
        if (i) for (unsigned j = 0; j < sizeof(build)/sizeof(build[0]); j++)
            if (unlinkat(roots[i], build[j], 0) && errno != ENOENT) failed = 1;
        /* Never recurse or remove unrecognized entries. */
        if (rmdir(root_paths[i])) failed = 1;
        close(roots[i]);
    }
    printf("CLEANUP=%s sandboxes_removed=%s\n", failed ? "FAIL" : "PASS", failed ? "NO" : "YES");
    return failed;
}
int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    struct rlimit core = {0,0}; setrlimit(RLIMIT_CORE, &core);
    struct sigaction sa = {.sa_handler = on_signal}; sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL); sigaction(SIGTERM, &sa, NULL);
    if (argc == 2 && !strcmp(argv[1], "--self-test")) return self_test();
    int inspect = argc == 4 && !strcmp(argv[1], "--inspect");
    if ((!inspect && argc != 3) || elf_version(EV_CURRENT) == EV_NONE) return 77;
    for (int i = 0; i < 2; i++) {
        root_paths[i] = argv[i+1+inspect];
        const char *name = strrchr(root_paths[i], '/');
        struct stat s;
        roots[i] = open(root_paths[i], O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
        if (!name || strncmp(name+1, ".aegisx-write-spike-", 20) || roots[i] < 0 ||
            fstat(roots[i], &s) || s.st_uid != getuid() || (s.st_mode & 0777) != 0700) return 77;
    }
    if (inspect) {
        size_t count = 0; int fake_fds[3] = {100,101,102};
        struct bpf_insn *insns = instructions(fake_fds, &count);
        int ok = btf_target() > 0 && insns;
        free(insns);
        printf("OFFLINE_CHECK=%s executable_sections=1 instructions=%zu BPF_loads=0 BPF_attaches=0\n", ok ? "PASS" : "FAIL", count);
        return ok ? 0 : 1;
    }
    if (check_caps()) { cleanup(); return 77; }
    if (interrupted) { cleanup(); return 130; }
    double deadline = now() + 30.0;
    pid_t child = fork();
    if (child == 0) _exit(worker());
    if (child < 0) { drop_caps(); cleanup(); return 1; }
    if (drop_caps()) { kill(child, SIGKILL); waitpid(child, NULL, 0); cleanup(); return 1; }
    int status = 0, stopped = 0;
    for (;;) {
        pid_t reaped = waitpid(child, &status, WNOHANG);
        if (reaped == child) break;
        if (reaped < 0 && errno != EINTR) { stopped = 1; kill(child, SIGKILL); break; }
        if (interrupted || now() >= deadline) { stopped = 1; kill(child, SIGKILL); break; }
        struct timespec pause = {0, 20000000}; nanosleep(&pause, NULL);
    }
    if (stopped) {
        while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
        puts("INTERRUPTED_OR_TIMEOUT: worker killed; Q1/Q2 incomplete => NOT_MEASURED");
    }
    puts("WORKER_REAPED=yes unpinned_BPF_fds_closed_by_worker_exit=yes");
    int cleaned = cleanup();
    return stopped ? 124 : cleaned ? 1 : WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}
