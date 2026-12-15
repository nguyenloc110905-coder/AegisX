# Chạy lại baseline và phép đo coverage

## Môi trường đã chuẩn bị

- Ubuntu-24.04 WSL2; user `aegisx-test` (UID 1000), mật khẩu khóa, không thuộc nhóm sudo. Tài khoản mặc định WSL không bị đổi.
- Snapshot: `/home/aegisx-test/aegisx-baseline/source` trên filesystem Linux. Mã gốc ở `/mnt/d/.../AegisX` chỉ được đọc và kiểm tra hash.
- Cache riêng: `/home/aegisx-test/aegisx-baseline/cache/uv`. Không dùng cache build trên ổ Windows vì đã quan sát lỗi quyền khi đổi từ root sang user thường.
- Python của từng thành phần trong `.venv` riêng; dependency được đồng bộ `--frozen --all-groups`.
- Coverage là công cụ đo thêm trong venv của **bản sao**, pin tại `kiem-thu/requirements-measurement.txt`. Không sửa dependency/lockfile gốc.

## Baseline không PostgreSQL

Từ PowerShell, mở shell của user kiểm thử:

```powershell
wsl -d Ubuntu-24.04 -u aegisx-test
```

Trong Ubuntu:

```bash
python3 -B /mnt/d/IT/ITCLASS/KTPM/BTL/AegisX/kiem-thu/scripts/run_baseline.py \
  --destination /home/aegisx-test/aegisx-baseline \
  --uv /mnt/d/IT/ITCLASS/KTPM/BTL/AegisX/kiem-thu/work/audit-tools/bin/uv
```

Lệnh tạo Run ID mới. Runner xóa các biến `AEGISX_*` và `DATABASE_URL` kế thừa khỏi môi trường con, rồi chỉ thêm URL test khi được truyền rõ ràng. Native vẫn opt-out. Các test thiếu điều kiện được ghi SKIP.

## API với PostgreSQL thật

Container chuyên dụng có tên `aegisx-qa-pg17-20261214`, PostgreSQL 17, database `aegisx_test`, role `aegisx_qa`, giới hạn RAM 512 MiB. Container dùng dữ liệu riêng, không gắn volume PostgreSQL của dự án. Cổng 55432 chỉ bind IP vEthernet WSL; không bind ra LAN.

Từ PowerShell nếu container đang dừng:

```powershell
docker start aegisx-qa-pg17-20261214
```

Từ Ubuntu với user kiểm thử:

```bash
python3 -B /mnt/d/IT/ITCLASS/KTPM/BTL/AegisX/kiem-thu/scripts/run_baseline.py \
  --destination /home/aegisx-test/aegisx-baseline \
  --uv /mnt/d/IT/ITCLASS/KTPM/BTL/AegisX/kiem-thu/work/audit-tools/bin/uv \
  --suites api \
  --postgres-url-file /mnt/d/IT/ITCLASS/KTPM/BTL/AegisX/kiem-thu/work/postgres/url.txt
```

URL/credentials nằm trong `work/` được Git bỏ qua, không sao chép vào báo cáo. Trước khi chạy lại phải xác minh kết nối đến đúng server và database; các test tích hợp có tạo/xóa bảng. IP vEthernet có thể thay đổi sau khi khởi động lại WSL, khi đó cần tạo lại cấu hình test cho địa chỉ mới. Không dùng URL database đang sử dụng của dự án.

Hết phiên kiểm thử, dừng đúng container này từ PowerShell:

```powershell
docker stop aegisx-qa-pg17-20261214
```

Không cần tắt toàn bộ Docker Desktop hoặc WSL, không chạy `down -v` hay reset database dự án.

## Tổng hợp bằng chứng

Trong thư mục gốc dự án trên Windows hoặc Ubuntu:

```bash
python3 -B kiem-thu/scripts/summarize_baseline.py TEN_RUN_ID
```

Trên Windows thay `python3` bằng `python` nếu cần. Công cụ sao lưu log/JUnit/coverage JSON/XML vào `ho-so/bang-chung/`, thêm dòng vào sổ lần chạy và giữ riêng kết quả fail/setup lỗi. HTML coverage nằm trong `results/<Run ID>/<suite>-coverage/index.html` để duyệt trên máy; mỗi báo cáo chỉ đại diện cho run đó.

Lệnh tổng hợp này áp dụng cho `RUN-BASELINE-*` và `RUN-PG-*` do `run_baseline.py` tạo. E2E và run tái hiện dùng định dạng metadata riêng; bằng chứng hiện tại của chúng đã được lưu trong hồ sơ, không truyền các ID đó vào công cụ tổng hợp baseline.

## Cách đọc coverage

- Line coverage = số statement được thực thi / tổng statement được công cụ phân tích.
- Branch coverage = số nhánh được thực thi / tổng nhánh được công cụ phân tích.
- `percent_covered` mặc định của coverage.py khi bật branch kết hợp statement và nhánh; không ghi nhầm nó thành line coverage.
- Phạm vi là `src` của từng thành phần Python. Không gộp Rust/eBPF, script shell, migration ngoài phạm vi hoặc tiến trình con chưa được instrument.
- Test CLI có thể chạy Python subprocess mà coverage của tiến trình cha không ghi nhận. Tỷ lệ thấp ở module CLI cần được phân tích cùng các test đó, không tự coi toàn bộ module chưa từng được kiểm thử.
- Thời gian chạy dưới coverage không được dùng làm số đo hiệu năng sản phẩm.
