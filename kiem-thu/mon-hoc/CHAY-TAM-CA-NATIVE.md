# Chạy tám ca đang SKIP trong VM thật

**Đã chốt 24/12/2026:** 2,463/2,463 Python PASS, 0 FAIL/ERROR/SKIP; Rust 44/44 PASS, 0 ignored. Cả 8 ca native đã chạy thật. Nhánh API/agent/launcher đều >90%. Xem [kết quả chốt và bằng chứng](KET-QUA-KHONG-SKIP.md). Các số liệu cũ bên dưới là lịch sử; Word/slide chưa cập nhật.

## Nhật ký trước khi chốt (giữ nguyên lịch sử)

Trạng thái: **đang dựng và chạy môi trường, chưa nghiệm thu**. Số cũ vẫn là
2.450 PASS + 8 SKIP; không đổi SKIP thành PASS khi chưa có JUnit mới.

Người dùng yêu cầu xử lý đủ tám ca sau khi xác nhận chưa có VM riêng.
Đã kiểm tra KVM hoạt động trong WSL Ubuntu-24.04; cài QEMU và cho riêng tài khoản
`aegisx-test` vào nhóm `kvm`. QEMU chạy bằng tài khoản thường.

VM mới: Fedora Cloud 44, kernel `6.19.10-300.fc44.x86_64`, Btrfs, KVM, RAM 1.536 MiB,
hai vCPU. Ảnh tải từ kho Fedora chính thức, kiểm tra chữ ký GPG của CHECKSUM và
SHA256 của đúng ảnh trước khi boot. Bằng chứng: `work/native-vm/image-verification.json`.
SSH chỉ chuyển tiếp trên loopback cổng 22281, ghim host key đã tạo riêng. Không có
thư mục host chia sẻ vào guest. Khóa và mật khẩu guest nằm trong thư mục 0700 của
tài khoản WSL, ngoài Git; không đưa vào báo cáo.

Tài khoản test guest `aegisxlab` UID1000; tài khoản root chỉ chuẩn bị gói hệ thống,
database, marker và artifact root-owned. Không chạy Python/Rust ứng dụng bằng root.
Chính sách sudo `%wheel ALL=(ALL) ALL` mặc định giữ nguyên, yêu cầu PAM. Harness
bên ngoài pytest xác thực tài khoản guest qua TTY riêng; chính test không đọc
mật khẩu hoặc sửa sudoers.

File vendor thật `/usr/lib/systemd/user/service.d/10-timeout-abort.conf` có SHA256
`65ada61f9dc2af8c0cf87c3c71fe0eea50a664c07d451cb478238aed64f1cf41`, khớp điều kiện
launcher. Chưa gọi đây là kết quả PASS của ca test khi chưa chạy pytest.

Ba venv dùng Python3.12 và lockfile gốc. Helper release và hai fault artifact dùng
ba target directory riêng; fault chỉ áp dụng trên bản sao, không sửa helper sản phẩm.
Chỉ CAP_BPF và CAP_PERFMON được cấp cho artifact root-owned bên trong guest.
API proof chỉ nghe loopback 58038/58039, dữ liệu vào PostgreSQL guest riêng.

PID allocator chỉ thay tạm trong guest cho ca PID reuse và được phục hồi trong
`finally`. Workload áp lực giữ nguyên giới hạn gốc của test. Chạy đầy đủ collection,
không sửa marker skipif, không deselect hoặc đổi assertion/thời hạn test.
Profile VM đo branch trong tiến trình pytest cho cả ba package, không instrument
thêm tiến trình con. Các CLI/fixture con vẫn chạy thật và giữ nguyên assertion;
coverage không lấy credit cho phần chỉ chạy trong con. Toàn bộ `src` vẫn nằm trong
mẫu số; gate vẫn yêu cầu từng package vượt 90% từ số đo mới.

Script:

- `prepare_native_vm.py`: xác minh ảnh và boot VM.
- `native_guest.py`: SSH/SCP ghim key, dựng gói nguồn, chuẩn bị admin và xác thực PAM ngoài pytest.
- `build_native_guest.sh`, `stage_native_helpers.sh`: build thường, stage admin tách riêng.
- `start_native_backends.py`: database migration và listener proof riêng.
- `run_native_strict_guest.py`: nguyên bộ full + supplemental, ghi run/JUnit/coverage.
- `strict_acceptance.py`: chỉ đạt khi không FAIL/ERROR/SKIP và nhánh từng package >90%.

Chưa cập nhật Word hoặc slide trong giai đoạn này. Kết quả và hạn chế thực tế sẽ
được bổ sung sau khi các lượt chạy kết thúc.

## Kết quả trung gian giữ nguyên lịch sử

- `RUN-STRICT-FULL-AGENT-20261223T190112.413656Z`: 451 PASS, 1 FAIL,
  0 SKIP. Oracle từ chối fixture trên tmpfs; sửa môi trường TMPDIR sang Btrfs,
  giữ nguyên danh sách filesystem oracle hỗ trợ.
- `RUN-STRICT-FULL-AGENT-20261223T190325.958093Z`: 450 PASS, 2 FAIL,
  0 SKIP. Một lỗi harness thiếu `AEGISX_NATIVE_PROVENANCE_RUN_ID`; luồng capture,
  đối chiếu file và HTTP đã qua nhưng chưa ghi được report. Bổ sung biến môi trường.
  Lỗi còn lại là shutdown nhận packet đang chờ trước SHUTDOWN_ACK.
- **QA-008 (sản phẩm):** source/coordinator thiếu luồng drain khi dừng. Bổ sung
  `stop_draining`, giữ kiểm tra session/sequence, lưu qua đường commit gốc, chỉ
  nhận kết thúc khi có ACK thật; lỗi ghi hoặc mất dữ liệu vẫn được ghi nhận.
  Không gửi ACK dữ liệu vào peer đã được yêu cầu đóng. Bổ sung regression SQLite
  cho success, lỗi commit, và gap/loss ở Coordinator; không sửa assertion dữ liệu
  hoặc thời hạn của PID-reuse. Fixture PID-reuse dùng luồng drain mới để giữ dữ
  liệu đến muộn. Source `stop()` cũ vẫn từ chối bỏ qua dữ liệu không được xử lý.
- `shutdown-before.xml` là lỗi tác giả test (sai cấp thư mục fixture), không tính
  là bug sản phẩm. `shutdown-contract-before.xml` ghi hai hợp đồng mới RED;
  `shutdown-contract-after.xml` ghi 24 ca liên quan PASS sau sửa.
- `RUN-STRICT-FULL-AGENT-20261223T191335.171916Z`: **452/452 PASS, 0 SKIP**;
  `RUN-STRICT-SUPPLEMENTAL-AGENT-20261223T191621.921658Z`: **227/227 PASS**.
  Đã chạy thật cả năm ca native Agent. PID allocator đã phục hồi `4194304`.
  Sau đó chuẩn hóa hai vị trí format và chạy lại lần cuối để hash đúng bản chốt.
- Hai fault build dùng bản sao dependency đã build để giảm thời gian. Mỗi target
  độc lập, không symlink; `cargo clean -p aegisx-ebpf-helper --release` xóa chính
  package trước khi dựng lại. Log reverse-patch và ba SHA256 khác nhau được giữ.

Đĩa VM được tắt sạch rồi sao chép sang filesystem Linux của WSL để giảm chi phí
I/O qua DrvFS. Đối chiếu SHA256 trước khi boot lại; bản cũ vẫn được giữ. Đây là
thay đổi backend lưu trữ VM, không phải đổi filesystem oracle hoặc giảm kiểm thử.
