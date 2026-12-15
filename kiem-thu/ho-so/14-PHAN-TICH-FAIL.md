# Phân tích các case FAIL

Cập nhật ngày 15/12/2026. Giữ nguyên source và test gốc trong toàn bộ quá trình.

## Lượt đầy đủ và lượt tái hiện

- API với PostgreSQL: `RUN-PG-20261214T152624.151811Z`, 1.144 PASS, 3 FAIL, 1 SKIP; có coverage.
- Chạy riêng đúng ba case đó: `RUN-REPRO-20261215T055747.668982Z`, 1 PASS, 2 FAIL; không bật coverage; không tăng timeout.
- [Log lượt đầy đủ](bang-chung/RUN-PG-20261214T152624.151811Z/api-console.log) và [log tái hiện](bang-chung/RUN-REPRO-20261215T055747.668982Z/api-console.log).

## QA-004 — Kỳ vọng EXEC_TEMP_PATH_UID0 mâu thuẫn policy severity

Case: `apps/api/tests/integration/test_postgres_execution.py::test_execution_pack_persists_idempotently_with_console_evidence_on_postgresql`.

Test đã đăng ký thiết bị, ingest/replay Event và đọc Detection từ PostgreSQL. Nó dừng tại assertion dòng 119: mong `("medium", 20)`, nhưng dữ liệu thực tế là `("low", 20)`.

Căn cứ đối chiếu:

- `apps/api/src/aegisx_api/detection/severity.py`: điểm 10..29 thuộc low.
- `apps/api/src/aegisx_api/detection/rules/execution.py`: rule UID0 từ đường dẫn tạm khai báo low/20.
- `apps/api/tests/detection/test_severity_policy.py`: hợp đồng hiện tại ghi `EXEC_TEMP_PATH_UID0: (20, "low")`.

Kết luận: **mâu thuẫn giữa kỳ vọng của các test**, có bằng chứng tái hiện trên PostgreSQL. Khả năng cao expectation tích hợp còn theo policy cũ; chưa tự kết luận sản phẩm sai hoặc tự sửa test vì chưa có đặc tả bên ngoài được phê duyệt. Các bước sau assertion này chưa được kiểm chứng bởi case thất bại đó.

Đề xuất: thống nhất policy chuẩn trước; nếu low/20 là hợp đồng được chọn, đồng bộ expectation tích hợp trong một đợt được phép sửa. Không nâng implementation thành medium/20 chỉ để một test đạt vì sẽ xung đột với ánh xạ toàn hệ thống.

## QA-005 — Kỳ vọng LISTENER_OPENED mâu thuẫn policy severity

Case: `apps/api/tests/integration/test_postgres_ingestion.py::test_device_registration_and_event_ingestion_on_postgresql`.

Assertion dòng 315 mong listener severity low; dữ liệu thực tế là informational. Điểm rule vẫn là 5.

Căn cứ đối chiếu:

- `severity.py`: 0..9 là informational.
- `test_severity_policy.py`: `LISTENER_OPENED: (5, "informational")`.

Kết luận: **mâu thuẫn kỳ vọng severity** tương tự QA-004, tái hiện cả khi chạy riêng. Không suy ra lỗi mất Event hoặc sai transaction từ FAIL này. Các kiểm tra phía sau assertion chưa được case này thực hiện hết.

Đề xuất: chốt hợp đồng severity và thống nhất unit/integration/tài liệu. Chưa sửa bất kỳ tệp gốc nào trong lần kiểm thử hiện tại.

## OBS-006 — CLI fd-summary vượt timeout 15 giây trong lượt đầy đủ

Case: `apps/api/tests/operator/test_fd_summary_cli.py::test_fd_summary_real_cli_empty_text_json_bounds_and_sanitized_failure`.

- Lượt đầy đủ: `asyncio.wait_for(p.communicate(), 15)` phát sinh TimeoutError khi gọi CLI dạng text sau bước đã nạp dữ liệu.
- Lượt chạy riêng, không coverage: PASS với chính timeout 15 giây của test gốc.
- Lượt PostgreSQL đầy đủ còn có cảnh báo thread/subprocess khi event loop đã đóng; cần xem log cùng failure, chưa coi chúng là lỗi độc lập đã xác định nguyên nhân.

Kết luận: **timeout có tính gián đoạn trong môi trường đo hiện tại; chưa xác định nguyên nhân**. Một lần PASS riêng không đủ đóng quan sát hoặc chứng minh không có lỗi sản phẩm. Chưa có căn cứ quy toàn bộ cho coverage, PostgreSQL, tải máy hay việc tạm dừng WSL.

Đề xuất: trong đợt sau, đo riêng thời gian khởi tạo CLI và truy vấn, ghi CPU/RAM và trạng thái WSL, lặp có kiểm soát cùng cấu hình. Không tự tăng timeout để làm xanh báo cáo. Lượt đầy đủ vẫn giữ kết quả FAIL lịch sử.

## Lỗi thiết lập đã tách riêng

| ID | Hiện tượng | Cách xử lý chỉ trong môi trường/công cụ |
|---|---|---|
| ENV-001 | Cache build trên /mnt/d báo Operation not permitted với user thường | Cache riêng trên filesystem Linux; baseline chạy được |
| ENV-002 | Database mới thiếu bảng devices | Thêm migration preflight; hai test từng lỗi thiếu bảng đã PASS trong lượt sau |
| QA-003 | Harness E2E gọi module không chạy main | Dùng console entrypoint aegisx-agent; E2E sau đó PASS |

Không gộp ba lỗi thiết lập/công cụ này thành ba lỗi sản phẩm. Sổ [07-LOI.csv](07-LOI.csv) giữ nguyên mã run, evidence và trạng thái để có thể truy vết.
