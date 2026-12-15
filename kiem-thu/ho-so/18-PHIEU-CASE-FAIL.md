# Ba phiếu test case FAIL có bằng chứng

Các phiếu sau diễn giải test gốc đã thực thi, không tạo ba test case mới. ID cụ thể và selector đầy đủ có trong [19-CASE-FAIL.csv](19-CASE-FAIL.csv). Kết quả lượt đầy đủ được giữ tách biệt với lần tái hiện. Không sửa source, assertion hay timeout.

Điều kiện chung: snapshot commit `fc2c43f98ed027cc354e995fa9657bedc85e0652`, Ubuntu-24.04 WSL2, user UID 1000. Hai integration case dùng PostgreSQL 17.12 đã migration; HTTP qua ASGITransport trong tiến trình, không phải gọi API triển khai qua mạng. Case CLI tự dùng database SQLite riêng trong fixture.

## QA-004 — Severity của tiến trình UID 0 từ đường dẫn tạm

| Mục | Nội dung |
|---|---|
| Mục tiêu | Kiểm tra ingest/replay Event và Detection được lưu nhất quán với kỳ vọng của test execution pack |
| Code test | [test_postgres_execution.py](../../apps/api/tests/integration/test_postgres_execution.py) |
| Kỹ thuật | Tích hợp API–PostgreSQL; so sánh expected/actual; dữ liệu đối chứng và replay |
| Dữ liệu nổi bật | Trong bộ năm Event tổng hợp: `process.exec_observed`, executable `/var/tmp/installer`, `uid=0`, PID 4244; UUID và timestamp sinh theo lần chạy. Các đường dẫn là chuỗi fixture, không thực thi tệp |
| Bước | Đăng ký device → gửi năm Event → replay cùng UUID → đọc Event/Detection từ PostgreSQL → so sánh rule, evidence, severity và score |
| Expected của test | `EXEC_TEMP_PATH_UID0` có `(severity, score) = (medium, 20)` |
| Actual | `(low, 20)`; assertion dòng 119 thất bại |
| Full run | FAIL — `RUN-PG-20261214T152624.151811Z` |
| Retest riêng | FAIL — `RUN-REPRO-20261215T055747.668982Z`, không coverage |
| Phân loại | `TEST_ORACLE_CONFLICT`, `OPEN_CONTRACT_REVIEW`; policy trung tâm và test policy hiện quy định low cho điểm 20 |
| Hướng xử lý đề xuất | Xác nhận policy chuẩn rồi đồng bộ kỳ vọng trong một đợt được phép sửa; hiện giữ nguyên test và bằng chứng |

Đăng ký, ingest và replay trước assertion đã qua; các kiểm tra sau assertion bị dừng, không được coi là đã PASS. Không suy ra dữ liệu bị mất hoặc eBPF thực tế đã được kiểm thử từ fixture mang nhãn `process_ebpf`.

## QA-005 — Severity của listener mở cổng 8080

| Mục | Nội dung |
|---|---|
| Mục tiêu | Kiểm tra đăng ký thiết bị, ingest các loại Event và lưu Detection listener |
| Code test | [test_postgres_ingestion.py](../../apps/api/tests/integration/test_postgres_ingestion.py) |
| Kỹ thuật | Tích hợp API–PostgreSQL; kiểm tra persistence, duplicate và đối chứng Event không sinh Detection |
| Dữ liệu nổi bật | Fixture `network.listener_opened`, local port 8080; cùng bộ có Event observed/realtime và coverage gap; UUID sinh theo lần chạy |
| Bước | Đăng ký device → gửi các batch fixture và replay → truy vấn Event/Detection → kiểm tra rule `LISTENER_OPENED` và severity |
| Expected của test | Listener severity `low`; score của rule là 5 |
| Actual | Severity `informational`, score 5; assertion severity dòng 315 thất bại |
| Full run | FAIL — `RUN-PG-20261214T152624.151811Z` |
| Retest riêng | FAIL — `RUN-REPRO-20261215T055747.668982Z`, không coverage |
| Phân loại | `TEST_ORACLE_CONFLICT`, `OPEN_CONTRACT_REVIEW`; policy trung tâm quy định điểm 0..9 là informational |
| Hướng xử lý đề xuất | Thống nhất hợp đồng severity rồi kiểm tra lại toàn case; không nâng severity chỉ để thỏa expectation cũ |

Chỉ khẳng định những assertion đã chạy tới vị trí thất bại; không coi những kiểm tra phía sau là đã hoàn tất.

## OBS-006 — CLI fd-summary vượt giới hạn chờ của test

| Mục | Nội dung |
|---|---|
| Mục tiêu | Kiểm tra CLI thực: rỗng/có dữ liệu, text/JSON, giới hạn truy vấn và lọc thông tin riêng |
| Code test | [test_fd_summary_cli.py](../../apps/api/tests/operator/test_fd_summary_cli.py) |
| Kỹ thuật | Kiểm tra subprocess CLI với SQLite fixture; kiểm tra output và timeout |
| Dữ liệu nổi bật | Ba Event `/dev/fd/3`, PID 42, cùng process incarnation; chuỗi `SECRET_*` là marker fixture để kiểm tra không lộ thông tin, không phải bí mật thực |
| Bước | Gọi CLI khi rỗng → nạp ba Event và Detection → gọi JSON → gọi text → các bước bounds và lỗi truy vấn nếu tiếp tục được |
| Expected của test | Mỗi `p.communicate()` hoàn tất trong 15 giây; text đã nạp dữ liệu có `match_count=3`, `process_incarnations=1`, không lộ marker |
| Actual full run | Lệnh text sau nạp dữ liệu vượt 15 giây, `TimeoutError`; chưa kiểm chứng hết các assertion phía sau |
| Full run | FAIL — `RUN-PG-20261214T152624.151811Z`, suite chạy dưới coverage |
| Retest riêng | PASS — `RUN-REPRO-20261215T055747.668982Z`, không coverage, vẫn timeout gốc 15 giây |
| Phân loại | `INTERMITTENT_TIMEOUT`, `OPEN_NOT_REPRODUCED_ISOLATED`; chưa xác nhận nguyên nhân |
| Hướng xử lý đề xuất | Lặp có giới hạn dưới điều kiện được ghi nhận; so sánh thời gian khởi động/truy vấn và tài nguyên; không tự tăng timeout |

Một lần chạy riêng PASS không xóa FAIL lịch sử hoặc chứng minh đã sửa lỗi. Chưa có căn cứ quy nguyên nhân cho coverage, database, tải máy hay WSL.

## Bằng chứng và cách tái hiện

- Lượt đầy đủ: [JUnit](bang-chung/RUN-PG-20261214T152624.151811Z/api-junit.xml), [console log](bang-chung/RUN-PG-20261214T152624.151811Z/api-console.log).
- Lượt tái hiện ba case: [JUnit](bang-chung/RUN-REPRO-20261215T055747.668982Z/api-junit.xml), [console log](bang-chung/RUN-REPRO-20261215T055747.668982Z/api-console.log), [metadata](bang-chung/RUN-REPRO-20261215T055747.668982Z/run.json).
- Quy trình môi trường: [12-CHAY-LAI-BASELINE.md](12-CHAY-LAI-BASELINE.md). Sau khi xác minh container test, URL và schema, gọi trong Ubuntu dưới user `aegisx-test`:

```bash
python3 -B /mnt/d/IT/ITCLASS/KTPM/BTL/AegisX/kiem-thu/scripts/reproduce_findings.py
```

Runner dùng snapshot cố định đã chuẩn bị; không tự khởi động PostgreSQL. Nó tạo Run ID mới, giữ test và timeout gốc. Nếu còn hai FAIL thì pytest trả exit code 1; đây là kết quả kiểm thử cần lưu, không tự coi công cụ hỏng. Không bảo đảm timeout gián đoạn sẽ tái hiện ở mọi lần chạy.

Khi viết báo cáo, trình bày QA-004 hoặc QA-005 theo chuỗi mục tiêu → dữ liệu → expected/actual → assertion/log → đối chiếu policy → kết luận có giới hạn; dùng OBS-006 minh họa vì sao phải lưu lịch sử và retest. Không mô tả chúng là ba lỗi sản phẩm đã xác nhận.
