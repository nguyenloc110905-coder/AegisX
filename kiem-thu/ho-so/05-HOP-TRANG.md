# Ví dụ hộp trắng và hộp đen: severity_for_score

Nguồn: `apps/api/src/aegisx_api/detection/severity.py`. Test gốc: `apps/api/tests/detection/test_severity.py`. Hàm ánh xạ điểm 0..100 thành mức ưu tiên điều tra; mức severity không phải xác suất mã độc.

## Hợp đồng và phân vùng

| Miền | Kỳ vọng |
|---|---|
| int 0..9 | informational |
| int 10..29 | low |
| int 30..59 | medium |
| int 60..79 | high |
| int 80..100 | critical |
| int ngoài 0..100 | ValueError |
| bool, float, string hoặc kiểu khác | ValueError |

EP chọn đại diện mỗi vùng. BVA chọn `-1,0,1`, `9,10,11`, `29,30,31`, `59,60,61`, `79,80,81`, `99,100,101`. Các giá trị ở đây là **thiết kế dữ liệu**, không phải khẳng định đã có tất cả case này trong bộ test gốc.

Test gốc có 15 cặp score/expected, 3 case ngoài miền, 4 case sai kiểu và 1 test kiểm tra bảng ngưỡng: tổng 23 case được pytest collect. Test policy khác còn duyệt toàn miền 0..100 qua severity của incident, nhưng kỳ vọng ở đó được đối chiếu với cùng hàm; cần bảng hợp đồng độc lập bên trên để tránh chỉ so cùng một cách tính.

## CFG rút gọn

```mermaid
flowchart TD
  S([Bắt đầu]) --> T{Kiểu int thuần?}
  T -- Không --> E1[ValueError: plain int]
  T -- Có --> R{Trong 0..100?}
  R -- Không --> E2[ValueError: range]
  R -- Có --> L{Còn ngưỡng trong bảng?}
  L -- Có --> C{score nhỏ hơn ngưỡng?}
  C -- Có --> B[Trả band tương ứng]
  C -- Không --> L
  L -- Không --> K[Trả critical]
```

Đây là đồ thị ở mức khối điều khiển. Biểu thức ghép, short-circuit và vòng lặp cần tách chi tiết nếu giảng viên yêu cầu tính cyclomatic complexity chính thức. Chưa gán một con số V(G) cho đồ thị minh họa và chưa khẳng định branch coverage đo được.

| Đường kiểm tra | Đầu vào đại diện | Test gốc liên quan |
|---|---|---|
| Từ chối kiểu | True, False, 10.0, "10" | `test_severity_for_score_rejects_non_int` |
| Từ chối miền | -1, 101, 1000 | `test_severity_for_score_rejects_out_of_range` |
| Trả ngay ngưỡng đầu | 0 hoặc 9 | `test_severity_for_score_bands` |
| Qua một/nhiều ngưỡng rồi trả band | 10, 30, 60 | `test_severity_for_score_bands` |
| Duyệt hết bảng, trả critical | 80 hoặc 100 | `test_severity_for_score_bands` |

## State transition để bổ sung vào báo cáo

Vòng đời delivery cần minh họa riêng: PENDING → ACKED khi server chấp nhận, PENDING → QUARANTINED khi bị từ chối vĩnh viễn; lỗi mạng tạm thời giữ PENDING. ACK không xóa bằng chứng journal. Test kế thừa liên quan nằm ở `apps/agent/tests/test_runner.py` và `test_local_store.py`. Đây là ví dụ phù hợp AegisX hơn việc sao chép state machine camera hoặc tài khoản của báo cáo mẫu.
