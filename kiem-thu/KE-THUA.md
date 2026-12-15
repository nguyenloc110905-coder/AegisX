# Những gì được kế thừa

Danh mục đầy đủ theo từng tệp ở [testing-inventory.csv](baseline/testing-inventory.csv). Kế thừa bằng cách tham chiếu test gốc và sao chép nguyên trạng cả source lẫn test vào bản thực hành; không tạo một bộ test khác có logic bị lệch.

Đã kiểm kê 495 tệp gốc, trong đó inventory có 341 tệp liên quan trực tiếp hoặc làm tài liệu/cấu hình hỗ trợ. Có 18 tệp `test_*.py` launcher, 58 API và 42 agent; đây chưa phải số test case đã collect hoặc đã chạy.

**Cập nhật sau kiểm kê:** đã collect 1.856 case pytest và chạy baseline cùng lượt API PostgreSQL. Kết quả hiện tại, coverage và E2E nằm trong [báo cáo tổng hợp](ho-so/15-BAO-CAO-TONG-HOP.md). Giữ số tệp, số hàm, số case và số lượt thực thi thành các đơn vị riêng; không gọi toàn bộ case collect là PASS.

| Nhóm | Nguồn có sẵn | Phạm vi và điều kiện |
|---|---|---|
| Launcher | `tools/launcher/tests/` | CLI, state, Compose, runtime, installer, service, consent, provenance; nhiều giả định Linux |
| API | `apps/api/tests/` | HTTP/schema/model, detection, scoring, correlation, incident, operator, retention; gồm cả test có mock/SQLite và tích hợp thật |
| Agent | `apps/agent/tests/` | Collector, identity, outbox, local store/policy, service, realtime, protocol, consent, reconciliation |
| PostgreSQL thật | `apps/api/tests/integration/` | Nhiều test cần `AEGISX_TEST_POSTGRES_URL`; thiếu điều kiện sẽ SKIP; đọc fixture từng tệp |
| Native Linux/eBPF | `components/ebpf-helper/tests/`, các test `*native*` | Rust, kernel/BTF, helper và quyền phù hợp; một số cần VM dùng riêng và bằng chứng native |
| Script kiểm tra | `scripts/check-*`, `scripts/test-*`, `scripts/validate-*` và các script hỗ trợ trong inventory | Kiểm tra nền tảng, helper, credential, provenance; đọc điều kiện trước khi chạy |
| Lab và phép đo | `labs/` | Fixture, self-test, đo detection/argv; self-test fixture không chứng minh detection đầu cuối |
| Cấu hình | `Makefile`, các `pyproject.toml`, `uv.lock`, `Cargo.toml`, `Cargo.lock`, `compose.yaml`, `.env.example` | Python 3.12, pytest 8.x, Ruff, mypy, PostgreSQL 17, Rust edition 2024 |
| Bằng chứng cũ | `docs/validation.md`, `docs/validation/`, `docs/progress.md` | Lệnh, số liệu, lỗi và giới hạn của các lần chạy trước |
| Tài liệu đối chiếu | README các thành phần, `docs/development.md`, kiến trúc, CLI, mô hình sự kiện, tài liệu detection/correlation | Làm căn cứ xác định kỳ vọng; inventory gồm toàn bộ `docs/` để không bỏ sót tài liệu hỗ trợ |

## Đọc các tab bạn đang mở

- `test_operator.py`: ví dụ tham số hóa kiểm tra lệnh đọc không tự khởi động runtime hay tạo lock; monkeypatch cô lập thao tác thật.
- `test_state.py`: bắt đầu tìm hiểu trạng thái và lock của launcher.
- `test_compose.py`: kiểm tra cách gọi/chọn Compose; phân biệt lệnh giả lập với container thật.
- `test_provenance_install.py`: đọc luồng consent/cài helper và fixture trước khi diễn giải kết quả.

## Giới hạn cần giữ khi viết báo cáo

- WSL2 là môi trường Linux để học và kiểm thử. Kết quả không tự đại diện cho Fedora hoặc Linux native mục tiêu.
- Agent trong Ubuntu quan sát tiến trình/mạng của Linux WSL, không phải toàn bộ Windows.
- Chưa có ứng dụng web: không lập kết quả kiểm thử giao diện web không tồn tại.
- SKIP không phải PASS. Test có mock không chứng minh eBPF hoặc PostgreSQL thật hoạt động.
- Database tích hợp phải riêng biệt, ví dụ `aegisx_test`; test có thể xóa/tạo bảng hoặc chạy migration. Chưa cấu hình/chạy nhóm này trong giai đoạn chuẩn bị.
- Không bật các biến `AEGISX_NATIVE_*` để ép test chạy trên WSL. Các gate native có yêu cầu riêng; để SKIP khi chưa đạt.
- `labs/detection-measure/README.md` có mô tả lịch sử rằng eBPF chưa mang argv; README gốc và tài liệu `docs/validation/2026-11-22-kernel-argv-capture.md` ghi nhận khả năng mới. Giữ nguyên tài liệu cũ và ghi rõ mốc phiên bản khi trích dẫn.
- Số lượng tệp/test không phải độ bao phủ mã nguồn. Chưa cài công cụ đo coverage hay thay đổi dependency.
