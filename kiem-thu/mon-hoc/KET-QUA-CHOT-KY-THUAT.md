# Kết quả chốt kỹ thuật — 18/12/2026

Ba việc kỹ thuật đã hoàn tất trong phạm vi công bố ở [BAN-GIAO.md](BAN-GIAO.md). Mã sản phẩm/test gốc giữ nguyên; bản chạy là candidate v2 có patch, nhận diện bằng manifest SHA-256 `de330282dbd795957ba78eae5bc307369673ea791324a3cc43fbdab166a62759`.

## Bằng chứng thực thi

1. Coverage Unit/Integration: `RUN-COURSE-COVERAGE-20261216T185259.739106Z`, cả ba package statement và tổng hợp >90%.
2. API Desktop: `RUN-POSTMAN-DESKTOP-20261216T191241.454476Z`, 10 request/19 assertion PASS; collection và environment đã export.
3. CLI/E2E: `RUN-E2E-20261217T195757Z`, 8 event offline được giữ; 44 event ACK đều có ở PostgreSQL, một device, checksum hợp lệ.
4. Smoke: `RUN-COURSE-SMOKE-20261217T195922.533012Z`, PASS trước load.
5. Load: `RUN-COURSE-LOAD-20261217T200038.002515Z`, 5 VU/30s, batch=1, think time 0,2s; p95 199.53 ms, 15.04 request/s, HTTP Error 0%; cả ba threshold PASS.
6. Checkout sạch: `RUN-CLEAN-CHECKOUT-20261217T200208.763492Z`, commit `74b1052f9fa14561e23c41d724424cec83a5e963`, 495 hash candidate khớp trước/sau, cache rỗng, ba venv mới, DB mới; Unit 657 PASS → full 1848 PASS/8 SKIP → extra 336 PASS.

Unit nằm trong full suite; tổng pytest duy nhất 2184 PASS/8 SKIP. Các case được parameter hóa không đồng nghĩa các kỹ thuật thiết kế đã được review thủ công toàn bộ. JUnit/log cho mỗi phase và package được lưu cùng RunID, bao gồm lý do từng SKIP.

## Đánh giá chất lượng và giới hạn

Trong phạm vi Python và workload đã kiểm, candidate vượt cổng độ phủ, không còn FAIL/ERROR trong các suite vừa chạy; chuỗi polling → journal → HTTP → PostgreSQL giữ được event qua outage/recovery. Kiểm duplicate dùng invariant `accepted + duplicates = số phần tử request hợp lệ`, kiểm cả DB và response, không chỉ mã 202. Severity oracle theo policy hiện hành; lỗi fixture await quan hệ ORM được sửa trong candidate mà giữ assertion nghiệp vụ.

Nhánh riêng API/agent/launcher là 84,62% / 81,72% / 86,73%, chưa đạt 90%. Rust/eBPF/native ngoài phạm vi; 8 SKIP không phải PASS. Threshold p95<500ms, HTTP/business error<1% là ngưỡng nhóm đề xuất trước chạy, không phải SLO giảng viên hoặc sản phẩm. Bài tải 30s không chứng minh công suất tối đa hay độ ổn định dài hạn. Các container khác cùng host vẫn tồn tại nên kết quả hiệu năng chỉ đại diện môi trường ghi trong run.

Checkout/venv/cache/DB mới đã được kiểm trên hệ điều hành WSL hiện có, chưa phải cài OS mới hay chạy trên máy thứ hai. Candidate patch chưa áp vào source sản phẩm main; clone main rồi chạy pytest nguyên trạng không tương đương quy trình tái tạo candidate. ZIP RC1 không chứa supplemental tests, phải giữ toàn bộ repo/kiem-thu. Không gán các run tự động cho thành viên đã tự thao tác tay.

## Bài học và hướng mở rộng

- Chốt oracle/hợp đồng trước khi sửa expected; tách lỗi sản phẩm, oracle, fixture và môi trường, giữ run FAIL trước retest.
- Dùng DB rỗng theo run để tránh dữ liệu cũ làm sai fixture migration; dependency frozen và venv mới giúp phát hiện phụ thuộc ngầm vào máy cũ.
- Gate coverage trước API và Desktop trước E2E/performance ngăn lấy bằng chứng cũ hoặc tầng sau bù thiếu cổng. Ghi riêng statement, branch và tổng hợp.
- Đợt sau ưu tiên các nhánh chưa phủ có rủi ro cao, môi trường native được cô lập, soak/stress và xác minh trên máy thứ hai. Chỉ bổ sung các phép thử đó khi có phạm vi/ngưỡng rõ.

## Hồ sơ và việc hoãn

Excel hiện tại có 25 sheet, RTM không còn các trạng thái cũ “chưa chạy HTTP/chưa chạy tải”. Hai lỗi bootstrap clone vì Git ownership được giữ trong CourseRuns và thư mục bằng chứng; xử lý bằng ngoại lệ chỉ cho đúng repository trong tiến trình upload-pack, không đổi cấu hình Git toàn cục. Phân công phụ trách rà soát/bàn giao từ đợt chốt được ghi trong `THANH-VIEN.json` và `Assignments`, không phải xác nhận người thực hiện quá khứ.

PDF, slide, demo plan và diễn tập ngoài phạm vi theo yêu cầu trước. Chưa tuyên bố toàn bộ gói nộp cuối đã hoàn thiện. Hướng dẫn lặp lại ở [CHAY-LAI-DOT-HOAN-THIEN.md](CHAY-LAI-DOT-HOAN-THIEN.md).
