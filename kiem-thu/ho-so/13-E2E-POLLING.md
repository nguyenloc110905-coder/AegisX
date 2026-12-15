# Kiểm thử đầu cuối polling và phục hồi khi API dừng

Case ID: `SYS-POLLING-01`; kịch bản `SCN-13`; yêu cầu `RQ-03`. Run đạt: `RUN-E2E-20261214T152913Z` (22:29:13 UTC+7, ngày 14/12/2026).

## Mục tiêu

Kiểm chứng collector polling thật → SQLite journal thật → HTTP loopback thật → FastAPI → PostgreSQL 17. Chủ động dừng đúng API của bài test để tạo mất kết nối, rồi khởi động lại và đối chiếu UUID bằng chứng. Không dùng FakeClient/ASGITransport cho luồng này.

## Điều kiện và cô lập

- User `aegisx-test`, UID 1000, không sudo; source snapshot và state riêng trong home Linux.
- Database riêng `aegisx_test_e2e_20261214t152913`, đã migration trước khi chạy; không dùng chung database của bộ pytest hoặc database dự án.
- Uvicorn chỉ bind loopback, chọn cổng chưa sử dụng; chỉ chạy trong thời gian test và được dừng trong cleanup.
- Gọi entrypoint `aegisx-agent collect-once` chính thức; không cài service nền.
- Realtime, credential telemetry và exec provenance tắt. Không cấp capability, không load BPF và không tạo hành vi mã độc.
- File credential của agent giữ trong state Linux riêng; báo cáo chỉ sao lưu UUID, số lượng và log cần thiết, không sao chép token.

## Bước và kết quả thực tế

| Giai đoạn | Thao tác | Accepted | Queued | Kết quả |
|---|---|---:|---:|---|
| Online | Khởi động API, đợi readiness, collect một chu kỳ | 30 | 0 | delivered |
| Outage | Dừng API test, collect chu kỳ tiếp theo | 0 | 11 | deferred; 11 Event giữ PENDING |
| Recovery | Khởi động lại API, collect chu kỳ tiếp theo | 22 | 0 | delivered; gửi 11 Event cũ và 11 Event phát sinh mới |

Sau phục hồi:

- 52 Event local và 52 Event tương ứng trên PostgreSQL; toàn bộ local ACKED có UUID hiện diện ở database.
- Cả 11 UUID được lưu khi outage đều chuyển sang ACKED.
- Database vẫn chỉ có 1 device; agent không đăng ký thêm thiết bị sau khi API phục hồi.
- `local-verify` xác nhận checksum hợp lệ.
- Có `system.status` và các loại Event process/network polling; không dùng số Event này làm số test case.
- API test đã dừng sau phiên. State/database được giữ để đối chiếu, không xóa bằng chứng.

## Bằng chứng và tái lập

[JSON tổng hợp và các UUID](bang-chung/RUN-E2E-20261214T152913Z/run.json), [online](bang-chung/RUN-E2E-20261214T152913Z/online.log), [offline](bang-chung/RUN-E2E-20261214T152913Z/offline.log), [recovery](bang-chung/RUN-E2E-20261214T152913Z/recovered.log), [kiểm tra checksum](bang-chung/RUN-E2E-20261214T152913Z/local-verify.log), [log API](bang-chung/RUN-E2E-20261214T152913Z/api-server.log).

Trong Ubuntu với user kiểm thử, khi container PostgreSQL test đang hoạt động:

```bash
/home/aegisx-test/aegisx-baseline/source/apps/api/.venv/bin/python -B \
  /mnt/d/IT/ITCLASS/KTPM/BTL/AegisX/kiem-thu/scripts/run_polling_e2e.py \
  --destination /home/aegisx-test/aegisx-baseline \
  --postgres-url-file /mnt/d/IT/ITCLASS/KTPM/BTL/AegisX/kiem-thu/work/postgres/url.txt
```

Mỗi lần chạy tạo database/state/Run ID mới. Số Event phụ thuộc hoạt động Linux lúc chạy; tiêu chí là quan hệ giữa PENDING, ACKED và UUID remote, không phải bắt buộc luôn có 52 Event.

## Giới hạn và bài học

Đây là một system scenario ngoài bộ 1.856 case pytest; không cộng các bước, 7 check hoặc 52 Event thành case mới. Test dừng dịch vụ API, không mô phỏng đầy đủ mất mạng vật lý, DNS, packet loss hoặc latency biến thiên. Trường `coverage_status=complete` là trạng thái do agent báo cho chu kỳ đó, không chứng minh polling bắt được mọi tiến trình thoáng qua.

Không khẳng định recall detection, tạo Incident, eBPF hay hiệu năng từ bài này. Mục tiêu đã đạt là giữ và giao lại bằng chứng của phiên polling có kiểm soát.

Lần thử `RUN-E2E-20261214T152813Z` chưa chạy collector vì công cụ gọi `python -m aegisx_agent.cli`, trong khi module này không tự gọi `main`; entrypoint đúng là console script. Công cụ đã phát hiện thiếu kết quả và báo FAIL thay vì coi exit code 0 là PASS. Đã giữ [run lỗi công cụ](bang-chung/RUN-E2E-20261214T152813Z/run.json), sửa riêng công cụ kiểm thử rồi chạy lại. Không sửa source AegisX.
