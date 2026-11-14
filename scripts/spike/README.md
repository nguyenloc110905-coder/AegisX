# Lát 0 — host file-write probe (chưa commit; native result ở docs/progress.md)

Python chỉ prepare/build; C là runner do bạn tự chạy. Nguồn `62d1ec491d1d`, kiểm SHA256.
Giữ metadata reader; scope đổi sang TGID còn sống + **hai directory fd pin**, chỉ direct
children `data/`, không recursive; pointer không xuất. Không cần lifecycle/start-time probe.
Một `BPF_PROG_LOAD`, một fexit/vfs_write, ba maps, không pin bpffs/auto-loader.
BPF chỉ ghi maps/ring metadata. Offsets host-pinned, kiểm BTF/object SHA; **không CO-RE portable**.

## Chuẩn bị và review — KHÔNG cần quyền BPF

```bash
python3 -B scripts/spike/host_file_write.py --prepare --btrfs-parent "$HOME"
# Lấy TMP_ROOT/BTRFS_ROOT từ output, gán vào spike_tmp và spike_btrfs.
"$spike_btrfs/probe" --self-test
"$spike_btrfs/probe" --inspect "$spike_tmp" "$spike_btrfs"
```

Dependencies: clang, cc, bpftool, pkg-config, libbpf/libelf/OpenSSL headers; không tự cài.
Review source ở đây và `BTRFS_ROOT/file_write.bpf.c`; compiler TMPDIR nằm trong sandbox.

## Lệnh bạn tự duyệt/chạy — không nằm trong script

```bash
sudo /usr/bin/env -i PATH=/usr/bin:/bin /usr/bin/setpriv \
  --reuid="$(id -u)" --regid="$(id -g)" --clear-groups \
  --bounding-set=-all,+bpf,+perfmon \
  --inh-caps=-all,+bpf,+perfmon --ambient-caps=-all,+bpf,+perfmon \
  "$spike_btrfs/probe" "$spike_tmp" "$spike_btrfs"
```

- `env -i`: xóa env tùy ý/LD_PRELOAD. `sudo` chỉ do bạn gọi thủ công.
- `reuid/regid/clear-groups`: runner không chạy root; bỏ supplementary groups.
- `bounding-set`: chỉ cho phép CAP_BPF (maps/program/link) và CAP_PERFMON (tracing/kernel metadata).
- `inh/ambient`: chuyển hai quyền qua exec, không setcap file. Parent bỏ quyền sau fork,
  worker sau attach/ring setup; cả hai NoNewPrivs. Không xin SYS_ADMIN/NET_ADMIN/SYS_RESOURCE.

## Output minh họa, KHÔNG phải kết quả native đã đo

```text
ATTACH=PASS programs_loaded=1 hook=fexit/vfs_write capabilities_dropped=yes
Q1 fs=tmpfs attach=PASS write_capture=PASS events=2 expected=2
Q2 fs=tmpfs metadata=PASS adapter=UNSUPPORTED_EXT4_ONLY
Q1 fs=btrfs attach=PASS write_capture=PASS events=2 expected=2
Q2 fs=btrfs metadata=PASS adapter=UNSUPPORTED_EXT4_ONLY
CLEANUP=PASS sandboxes_removed=YES
```

Q2 so dev/inode/fs magic với `fstat/fstatfs`; driver_code2 chỉ nghĩa non-ext4.
Mismatch → FAIL, thiếu event → NOT_MEASURED. Counters expected:4/4/0/0/0.
`negative/` cùng sandbox nhưng ngoài allow-set phải không emit. Mỗi FS write8→rename→write4;
**không chứng minh sensor open/create/rename**. Kernel/SELinux/memlock fail thì giữ lỗi, không nâng quyền.

Adapter ở `.worktrees/ransomware-evidence-design/components/ebpf-helper/src/file_identity.rs:57–58`
chặn driver!=1 hoặc magic!=0xef53; `:60–64` đòi UUID/generation khác0. Chưa sửa;
cần adapter FS-specific, lifetime/inode-reuse proof, không chỉ thêm magic allowlist.

Watchdog30s/Ctrl+C/TERM kill+reap worker, unlink đúng tên biết; không rm-rf/ghi ngoài sandbox.
Worker thoát đóng link/program/maps. Native cleanup/Ctrl+C chưa đo.
SIGKILL parent/mất điện không thể bảo đảm dọn thư mục; nếu còn sandbox hoặc hủy trước khi chạy:
`python3 -B scripts/spike/host_file_write.py --discard "$spike_btrfs"` (kiểm owner/mode/dev/inode).
Prepare/inspect giữ sandbox để review; runner tự dọn khi chạy.
[libbpf BTF parser](https://raw.githubusercontent.com/libbpf/libbpf/v1.6.3/src/btf.c), [ring reader](https://raw.githubusercontent.com/libbpf/libbpf/v1.6.3/src/ringbuf.c): chỉ dùng parse/read, không object auto-loader.
