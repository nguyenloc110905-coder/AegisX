# Kết quả đợt kiểm thử nhánh >90%

**Trạng thái cổng: ĐẠT**. Giữ nguyên mọi FAIL/ERROR/SKIP; không dùng số lịch sử thay thế số mới.

| Thành phần | Tổng ca duy nhất | PASS | SKIP | Nhánh | Statement | Tổng hợp |
|---|---:|---:|---:|---:|---:|---:|
| api | 1319 | 1319 | 0 | 90.63% | 95.86% | 94.53% |
| agent | 679 | 679 | 0 | 90.64% | 95.39% | 94.39% |
| launcher | 465 | 465 | 0 | 90.29% | 93.13% | 92.41% |

Tổng JUnit: PASS 2463, FAIL 0, ERROR 0, SKIP 0.
Unit 657 ca là tập con của regression; các lượt retest lặp lại không cộng vào tổng duy nhất. Coverage áp dụng ba package Python; bằng chứng native và Rust được lưu riêng.

## Các điều kiện còn thiếu

Không còn điều kiện thiếu trong phạm vi cổng này.

## Bằng chứng

- `gate.json`: kết quả cổng và RunID nguồn.
- `cases.csv`: từng ca, kết quả và lý do SKIP/FAIL từ JUnit gốc.
- `qa007-cycle.csv`: hai ca FAIL trước sửa và actual/expected sau sửa từ JUnit thật; không cộng các lượt lặp vào tổng ca duy nhất.
- `qa008-cycle.csv` (nếu có): lỗi shutdown native và regression RED → PASS, ghi rõ thay đổi fixture.
- `api/html`, `agent/html`, `launcher/html`: coverage chi tiết từng dòng/nhánh.
- Nhật ký lỗi và sửa: `kiem-thu/mon-hoc/HOAN-THIEN-KHONG-SKIP-NHANH.md`.

Chưa đồng bộ Word, slide hoặc các snapshot nghiệm thu cũ.
