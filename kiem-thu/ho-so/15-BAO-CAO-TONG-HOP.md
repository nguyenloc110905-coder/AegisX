# Báo cáo kiểm thử AegisX — bản tổng hợp 2

Cập nhật: 15/12/2026, UTC+7. Phiên bản sản phẩm cố định: `fc2c43f98ed027cc354e995fa9657bedc85e0652`. Không thay source/test/config/dependency gốc; chỉ tạo công cụ, hồ sơ và môi trường kiểm thử riêng.

## Mục tiêu và phạm vi

Kiểm chứng chức năng đã triển khai và chọn các test tiêu biểu để giải thích với giảng viên. Phạm vi gồm API/schema/token, detection/severity, journal/retry/quarantine, transaction, CLI/consent, PostgreSQL thật và một kịch bản đầu cuối polling.

Kế thừa 118 tệp Python chứa 741 hàm test, collect thành **1.856 case pytest**. Ngoài ra có 44 khai báo Rust và các unittest/script/lab được kiểm kê riêng; chưa gộp chúng vào tổng case đã chạy.

Yêu cầu trong RTM được suy ra từ tài liệu và hợp đồng hiện có trong code; chưa có rubric/đặc tả độc lập của giảng viên để khẳng định đây là toàn bộ yêu cầu nghiệm thu.

Đã bổ sung **19 case độc lập** dành cho học phần, giữ riêng khỏi bộ kế thừa: **17 PASS, 2 FAIL**, tái hiện cùng kết quả ở hai lượt. Hai FAIL thuộc một candidate về cách đếm duplicate, chưa xác nhận lỗi sản phẩm vì hợp đồng API chưa quy định rõ đơn vị đếm. Xem [thiết kế và kết quả theo case](20-CASE-DOC-LAP.csv), [phân tích và bằng chứng](23-KET-QUA-TEST-DOC-LAP.md).

## Môi trường và phương pháp

- Ubuntu-24.04 WSL2, Python 3.12.3, user kiểm thử UID 1000 không sudo; snapshot trên filesystem Linux.
- Dependency sản phẩm theo uv.lock; coverage.py 7.18.0 cài riêng vào venv bản sao.
- PostgreSQL 17.12 trong container riêng, database/role riêng, chỉ bind mạng vEthernet WSL. [Chứng cứ server](bang-chung/postgres-environment/server-proof.json).
- Baseline không PostgreSQL và API có PostgreSQL là hai run khác nhau. Cả hai cùng commit, nhưng không cộng số PASS lặp giữa các run.
- Phối hợp EP, BVA, bảng quyết định, chuyển trạng thái, hộp trắng/CFG, fault injection, integration và system polling. Không coi “automation” là một mức riêng vì các mức đều có thể tự động hóa.

## Kết quả bộ test kế thừa

### Baseline khi chưa bật PostgreSQL

Run `RUN-BASELINE-20261214T151812.103566Z`:

| Thành phần | Tổng case | PASS | FAIL | SKIP | ERROR |
|---|---:|---:|---:|---:|---:|
| API | 1.148 | 1.069 | 0 | 79 | 0 |
| Agent | 452 | 447 | 0 | 5 | 0 |
| Launcher | 256 | 254 | 0 | 2 | 0 |
| Tổng | **1.856** | **1.770** | **0** | **86** | **0** |

### Khi bổ sung PostgreSQL thật

API run `RUN-PG-20261214T152624.151811Z`: **1.144 PASS, 3 FAIL, 1 SKIP**. Migration preflight đạt; các test tích hợp đã kết nối database thật. Giao tiếp HTTP trong phần lớn test này dùng ASGITransport trong tiến trình, không đồng nghĩa đã triển khai toàn hệ thống qua mạng.

Tổng hợp theo lượt đầy đủ gần nhất **của từng thành phần**, không phải một run duy nhất:

| Thành phần | Run được dùng | PASS | FAIL | SKIP | ERROR |
|---|---|---:|---:|---:|---:|
| API | PostgreSQL đầy đủ | 1.144 | 3 | 1 | 0 |
| Agent | Baseline đầy đủ | 447 | 0 | 5 | 0 |
| Launcher | Baseline đầy đủ | 254 | 0 | 2 | 0 |
| Tổng 1.856 case | Không đếm lặp giữa các run | **1.845** | **3** | **8** | **0** |

8 SKIP gồm: 1 API cần báo cáo VM native riêng; 5 agent cần gate/fixture native; 1 launcher cần VM/admin/sudo dành riêng; 1 launcher chỉ áp dụng khi host có vendor systemd override được test đó kiểm tra. Không tính SKIP là PASS.

### Tái hiện ba failure

Run `RUN-REPRO-20261215T055747.668982Z`, không bật coverage: **2 FAIL, 1 PASS**. Hai mismatch severity tái hiện; timeout CLI không tái hiện khi chạy riêng. Không dùng lần PASS riêng để ghi lại lượt đầy đủ thành PASS. Xem [phân tích chi tiết](14-PHAN-TICH-FAIL.md).

## Coverage đo được

Phạm vi: mã trong `src` của ba thành phần Python, có branch instrumentation. API lấy từ run PostgreSQL; agent/launcher từ baseline.

| Thành phần | Line/statement coverage | Branch coverage |
|---|---:|---:|
| API | **89,26%** | **80,50%** |
| Agent | **88,45%** | **76,44%** |
| Launcher | **76,26%** | **69,26%** |

Mở báo cáo HTML trên máy: [API](../results/RUN-PG-20261214T152624.151811Z/api-coverage/index.html), [agent](../results/RUN-BASELINE-20261214T151812.103566Z/agent-coverage/index.html), [launcher](../results/RUN-BASELINE-20261214T151812.103566Z/launcher-coverage/index.html). JSON/XML đo gốc được lưu cùng log/JUnit trong các thư mục bằng chứng tương ứng.

Riêng `detection/severity.py` đạt **100% dòng và nhánh** trong run API. Tuy vậy, hai test tích hợp vẫn mâu thuẫn với policy severity: đây là ví dụ rõ rằng coverage cao không thay thế việc thống nhất kỳ vọng.

Coverage không bao gồm Rust/eBPF, toàn bộ shell/migration hoặc các subprocess Python chưa được instrument. Một số CLI đã được test qua subprocess nhưng không được tính vào coverage của tiến trình cha. Không dùng thời gian chạy dưới coverage để công bố SLO hiệu năng.

Các vùng cần rà soát theo rủi ro: installer/provenance/realtime của launcher, xử lý lỗi journal/outbox và các nhánh phục hồi. Cần đọc missing-line/branch cùng test và các subprocess trước khi quyết định thêm case, không chỉ chọn module có tỷ lệ thấp.

## Kịch bản đầu cuối polling thật

`SYS-POLLING-01`, run `RUN-E2E-20261214T152913Z`: **PASS**.

| Giai đoạn | Accepted | Queued | Diễn giải |
|---|---:|---:|---|
| Online | 30 | 0 | Thu thập và gửi qua HTTP vào PostgreSQL |
| API dừng | 0 | 11 | Giữ 11 Event PENDING trong journal |
| API phục hồi | 22 | 0 | Gửi 11 Event cũ cùng 11 Event mới |

Có 52 Event ACKED local với UUID hiện diện trên PostgreSQL, 1 device duy nhất và checksum local hợp lệ. Đây là **1 system scenario ngoài pytest**, không phải 52 test case. Xem [bài thực nghiệm và bằng chứng](13-E2E-POLLING.md).

## Sai lệch đã ghi nhận

| ID | Phân loại | Kết luận hiện tại |
|---|---|---|
| ENV-001 | Môi trường | Đã xử lý cache, giữ run setup thất bại |
| ENV-002 | Thiết lập test | Đã bổ sung migration; không còn lỗi thiếu bảng ở hai test liên quan |
| QA-003 | Công cụ E2E | Đã dùng entrypoint đúng, E2E tái chạy PASS |
| QA-004 | Mâu thuẫn kỳ vọng | Integration mong medium/20, policy hiện tại low/20; đang mở |
| QA-005 | Mâu thuẫn kỳ vọng | Integration mong low/5, policy hiện tại informational/5; đang mở |
| OBS-006 | Timeout gián đoạn | FAIL trong suite, PASS riêng; chưa xác định nguyên nhân, tiếp tục theo dõi |
| QA-007 | Candidate số đếm response | Hai case độc lập FAIL ở hai run; DB giữ đúng số Event; cần chốt duplicates tính theo phần tử hay UUID phân biệt |
| ENV-008 | Công cụ sao lưu | Lỗi copy metadata WSL/DrvFS trước khi chạy test; đã sửa runner, giữ hồ sơ setup riêng |

Không gọi tám bản ghi là tám lỗi sản phẩm. Không sửa source hoặc kỳ vọng test gốc trong phạm vi đã thống nhất.

## Đánh giá và phần còn lại

Dự án có nền tảng test đủ sâu để làm báo cáo kiểm thử có bằng chứng. Đã có baseline, integration PostgreSQL thật, coverage và system polling có phục hồi kết nối. Tuy nhiên **chưa thể kết luận bộ test kế thừa đạt hoàn toàn** vì còn 3 FAIL trong lượt đầy đủ và 8 SKIP.

Ưu tiên tiếp theo:

1. Thống nhất hợp đồng severity rồi mới xem xét đồng bộ test/tài liệu trong đợt được phép sửa.
2. Chẩn đoán timeout CLI bằng thời gian từng bước và trạng thái tài nguyên, giữ nguyên ngưỡng khi chưa có căn cứ thay đổi.
3. Rà missing branches theo rủi ro và hoàn thiện RTM; không tự gán mức phủ yêu cầu 100%.
4. Nếu mở rộng phạm vi, chuẩn bị VM/gate native để kiểm thử Rust/eBPF và workload hiệu năng với ngưỡng xác định trước.

Chưa đánh giá malware-family recall, hiệu quả chặn tấn công, toàn bộ Linux distro hoặc hiệu năng tải dài hạn. WSL2 và một phiên polling không đại diện cho mọi host Linux. [Native preflight](native-preflight-2026-12-14.json) chỉ ghi điều kiện hiện có, không chứng minh native capture đạt hay không được hỗ trợ.

## Gợi ý trình bày với giảng viên

Chọn sáu câu chuyện: BVA/CFG severity; hai test có oracle mâu thuẫn; API chống trùng; transaction/journal khi lỗi; CLI/consent; và E2E outage/recovery thật. Với mỗi câu chuyện trình bày yêu cầu → dữ liệu → kỳ vọng → thực thi → bằng chứng → giới hạn. Không chỉ đưa ảnh dòng PASS hoặc số lượng test.

Bằng chứng đầy đủ nằm ở [sổ lần chạy](06-LAN-CHAY.csv), [sổ sai lệch](07-LOI.csv), [RTM](03-RTM.csv), các JUnit/log/coverage JSON/XML trong `bang-chung/`. Metadata run API PostgreSQL bắt đầu 14/12 và kết thúc 15/12; thời gian pytest báo là 534,01 giây, không dùng khoảng wall-clock đó làm benchmark.
