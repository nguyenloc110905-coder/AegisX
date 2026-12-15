# Mẫu ghi nhận kiểm thử

**Bản tổng hợp hiện tại:** [Báo cáo kiểm thử AegisX](ho-so/15-BAO-CAO-TONG-HOP.md), cập nhật 15/12/2026. Kết quả theo lượt đầy đủ gần nhất: 1.845 PASS, 3 FAIL, 8 SKIP trên 1.856 case pytest; system polling thật PASS được ghi riêng. [Run minh họa 58 case](ho-so/08-KET-QUA-DAI-DIEN.md) là bằng chứng lịch sử, không cộng thêm vào tổng.

Phần bên dưới là mẫu ghi nhận cho các run tiếp theo; không dùng số liệu cũ làm kết quả mới.

## Thông tin một lần chạy

- Mã lần chạy / thời gian và múi giờ:
- Người thực hiện:
- Commit / baseline:
- Windows / WSL / Ubuntu / kernel:
- Python / uv / dependency lock:
- Thành phần và phạm vi kiểm thử:
- Lệnh thực thi chính xác:
- Điều kiện trước khi chạy / fixture / database:
- Đường dẫn log và JUnit XML:
- PASS / FAIL / SKIP / ERROR (ghi riêng):
- Giới hạn và nhận xét:

## Bảng test case

| ID | Yêu cầu/nguồn | Loại test | Điều kiện/dữ liệu | Bước thực hiện | Kỳ vọng | Thực tế | Trạng thái | Bằng chứng |
|---|---|---|---|---|---|---|---|---|
| TC-001 | Chưa chọn | Chưa xác định | Chưa ghi | Chưa thực hiện | Chưa xác định | Chưa chạy | NOT RUN | Chưa có |

Đối chiếu tên test với yêu cầu trước khi gọi là unit/integration/system. Một thư mục tên integration không đủ để khẳng định đã kết nối dịch vụ thật. Với lab detection, phân biệt fixture chạy thành công, Event quan sát được, Detection khớp và Incident tạo ra.

## Phiếu lỗi

- ID / tiêu đề / mức ảnh hưởng:
- Môi trường / commit:
- Các bước tái hiện và dữ liệu đầu vào:
- Kỳ vọng / thực tế:
- Log / ảnh / UUID bằng chứng:
- Khả năng tái hiện:
- Phân loại ban đầu: lỗi sản phẩm / thiếu môi trường / chưa đủ bằng chứng:

Giai đoạn này chỉ ghi nhận lỗi, chưa sửa mã. Khi tổng hợp, tách kết quả mới khỏi báo cáo cũ, không tính SKIP là PASS và không suy ra hiệu quả phát hiện mã độc ngoài thực tế từ fixture mô phỏng.

Tra cứu phục vụ viết báo cáo: [nơi lưu case, kết quả và bằng chứng](ho-so/17-LUU-TRU-VA-SU-DUNG-HO-SO.md); có phiếu chi tiết ba case FAIL và cách kiểm tra SHA-256 của hồ sơ.
