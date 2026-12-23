# Đợt hoàn thiện: không SKIP, coverage nhánh > 90%

**Đã chốt 24/12/2026:** 2,463/2,463 Python PASS, 0 FAIL/ERROR/SKIP; Rust 44/44 PASS, 0 ignored. Cả 8 ca native đã chạy thật. Nhánh API/agent/launcher đều >90%. Xem [kết quả chốt và bằng chứng](KET-QUA-KHONG-SKIP.md). Các số liệu cũ bên dưới là lịch sử; Word/slide chưa cập nhật.

## Nhật ký trước khi chốt (giữ nguyên lịch sử)

Yêu cầu ngày 23/12/2026: kiểm tra toàn bộ phạm vi, giữ FAIL thật, sửa và retest; nhánh >90% ở từng API/agent/launcher. Chưa sửa Word/slide trong đợt này. Không sửa/xóa lịch sử đã chốt để tạo tỷ lệ mới.

## Kết quả đã xác minh

- Đã tái hiện lỗi đếm trùng trên mã workspace: `RUN-STRICT-BEFORE-API-20261223T160615.398859Z`: **11 ca, 9 PASS, 2 FAIL, 0 SKIP, 0 ERROR**; source không đổi trong lúc chạy.
- Hai ca FAIL: `AX-API-002`, `AX-API-003` trong `tests-independent/api/test_ingestion_risks.py`. Expected được giữ nguyên: đếm trùng theo từng phần tử request; số Event trong DB không tăng do replay.
- Sửa ở `apps/api/src/aegisx_api/services/telemetry_ingestion.py`: khởi tạo duplicate count bằng 0, tăng cho mỗi phần tử đã có trong tập seen; không lấy số UUID phân biệt trong DB làm số lần lặp trong request. Retest cùng 11 ca, giữ nguyên expected: `RUN-STRICT-BEFORE-API-20261223T161049.762863Z`: **11 PASS, 0 FAIL, 0 SKIP**. Tên run vẫn có BEFORE vì lúc đó driver chưa có phase RETEST; đây là lượt sau sửa, không đổi tên log cũ.
- Coverage nhánh lịch sử: API 84,62%, agent 81,72%, launcher 86,73%. Số đo mới đã hoàn tất: **API 90,49% (1.265/1.398), agent 90,69% (789/870), launcher 90,29% (558/618)**. Cả ba package đều vượt 90%, không thêm omit/exclusion/no-branch. Xem `results/STRICT-GATE-20261223T172004.067076Z/gate.json`; gate chỉ còn lỗi **8 SKIP**, không còn lỗi hash/collection/failure/coverage.
- Unit: API 599, agent 51, launcher 7; **657/657 PASS, 0 SKIP**. Đây là tập con trong regression, không cộng thêm vào tổng ca duy nhất.
- Agent gốc: 447 PASS + 5 SKIP; bổ sung: 222 PASS. Launcher gốc: 254 PASS + 2 SKIP; bổ sung: 209 PASS. Không gọi các ca SKIP là PASS.
- API gốc sau sửa và đổi cách đo: `RUN-STRICT-FULL-API-20261223T170554.129681Z`: **1.147 PASS, 1 SKIP, 0 FAIL/ERROR**, 750,72 giây; source/test không đổi trong lượt chạy. API bổ sung `RUN-STRICT-SUPPLEMENTAL-API-20261223T164231.279640Z`: **171/171 PASS**. Các hợp đồng thời gian 15 giây vẫn giữ nguyên và đều PASS.
- Tổng duy nhất: **2.458 ca = 2.450 PASS + 8 SKIP, 0 FAIL/ERROR**. Có thêm 266 ca component so với 2.192 ca lịch sử. Chưa đạt yêu cầu **100% PASS, 0 SKIP**; không ghi 100% bằng cách loại các ca chưa chạy.
- Bảng kết quả và CSV: `results/STRICT-GATE-20261223T172004.067076Z/REPORT.md`, `cases.csv`, `qa007-cycle.csv`. RunID dùng UTC; đợt chạy kéo dài qua 23–24/12 theo giờ UTC+7.
- Chưa có VM native riêng; người dùng xác nhận ngày 23/12. WSL có `/dev/kvm`, nhưng user kiểm thử không truy cập được; chưa có QEMU/cloud-localds. Không giả lập bằng chứng native thành PASS.

## Tám ca SKIP cần đóng

| Nhóm | Ca | Điều kiện thực thi thật |
|---|---|---|
| Agent | `test_native_mixed_stream_is_durable_and_reopens_exactly` | VM riêng; helper, fixture credential và consent |
| Agent | `test_native_partial_read_and_load_failure_preserve_lifecycle` | VM riêng; native fault artifacts riêng |
| Agent | `test_native_exec_context_is_durable_and_delivered_exactly` | VM riêng; helper provenance và backend riêng |
| Agent | `test_native_reused_pid_keeps_distinct_process_and_event_identity` | VM riêng; PID allocator tạm giới hạn |
| Agent | `test_native_loss_is_visible_and_overhead_is_measured` | VM riêng; pressure workload có giới hạn |
| API | `test_native_vm_report_matches_authoritative_postgres_evidence_read_only` | Report native sinh thật và PostgreSQL tương ứng |
| Launcher | `test_native_cli_consent_matrix_rollback_lock_and_agent_guard` | VM riêng; tài khoản admin riêng, sudo được xác thực |
| Launcher | `test_reviewed_systemd_vendor_timeout_dropin_is_compatible` | File override Fedora được review hoặc fixture component trung thực |

## Tiêu chí chốt mới

1. JUnit không failure/error/skipped; không deselect hoặc thay expected để ép xanh.
2. Coverage branch, statement và tổng hợp đều >90% từng package; không thêm omit/exclusion/no-branch để nâng số.
3. Cùng source revision, giữ hash test/source và dữ liệu gốc; kết quả native phải đi kèm môi trường thật.
4. Bug log phân biệt lỗi sản phẩm, lỗi test/fixture và lỗi môi trường; giữ trước/sau sửa.
5. Chỉ sau khi đạt mới đồng bộ số liệu cho người dùng sửa Word rồi slide.

## Phân loại lỗi và thay đổi

| Mã | Loại | Biểu hiện / căn cứ | Sửa | Bằng chứng |
|---|---|---|---|---|
| QA-007 | Sản phẩm | Request retry chứa nhiều lần cùng UUID đã có trong DB: số duplicate trả về thấp hơn số phần tử bị loại | Đếm từng phần tử đã seen; không tạo thêm Event | 2 FAIL trước sửa → 11/11 PASS sau sửa; hai RunID ở trên |
| TEST-01 | Test oracle | EXEC_TEMP_PATH_UID0 có score 20; test kỳ vọng medium dù policy chung đặt 10..29 là low | Kỳ vọng low/20, giữ nguyên score, UUID, evidence và kiểm tra DB | `apps/api/src/aegisx_api/detection/severity.py`; policy không thay đổi |
| TEST-02 | Test oracle | LISTENER_OPENED có score 5; test kỳ vọng low dù policy 0..9 là informational | Kỳ vọng informational/5, giữ nguyên các assertion còn lại | Cùng policy; không tăng severity sản phẩm để làm test xanh |
| TEST-03 | Fixture async | Truy cập incident.candidates khi quan hệ chưa được refresh có thể gây lazy I/O ngoài greenlet | Refresh riêng quan hệ candidates trước khi kiểm tra | Vẫn yêu cầu incident cũ có đúng 1 candidate, version không đổi và incident mới được tạo |
| ENV-01 | Hạ tầng runner | Chạy chung test gốc và test học phần gây trùng module conftest, 3 collection ERROR | Tách full và supplemental; gộp coverage từ hai lượt cùng mã nguồn | `RUN-STRICT-FULL-API-20261223T162741.022274Z`; không ghi là bug sản phẩm |
| ENV-02 | Đo lường / thời gian | Full đầu có CLI timeout 15 giây; full sau có test lock-wait vượt giới hạn khi instrument thêm subprocess. CLI help không instrument được đo 6,518 giây trên môi trường hiện tại | Chạy lại nguyên bộ với coverage trong tiến trình pytest, không instrument thêm các CLI/migration con; giữ nguyên giới hạn 15 giây và mọi assertion | Đối chứng đủ 1.148 ca: 1.147 PASS, 1 SKIP, 0 FAIL; không loại module khỏi mẫu số coverage; không ghi timeout của phép đo là bug sản phẩm |
| AUTHOR-01 | Test mới đang soạn | Ba assertion của test journal dùng nhầm tên result.reason thay cho failure_category | Sửa tên thuộc tính, giữ nguyên loại lỗi mong đợi | Lượt đầu 58 PASS/3 FAIL; retest 61 PASS; không tính là bug sản phẩm |

Các thay đổi TEST-01..03 đã có trong patch candidate v2 trước đây và nay được áp dụng vào workspace. Không kể lại chúng như ba bug mới của sản phẩm. Lượt regression đầu giữ snapshot test cũ; lượt retest dùng snapshot mới, cả hai lưu độc lập.

Full trước sửa oracle: `RUN-STRICT-FULL-API-20261223T163213.676596Z`: **1.144 PASS, 3 FAIL, 1 SKIP**. Ba FAIL thực tế là hai oracle severity (TEST-01/02) và `operator/test_cli.py::test_real_cli_json_text_watch_and_not_found` timeout (ENV-02). TEST-03 không FAIL trong lượt này; đó là sửa fixture đã có trong patch cũ, không phải bug mới vừa phát hiện.

Căn cứ độc lập để sửa oracle severity: `apps/api/tests/detection/test_severity_policy.py` khai báo `EXPECTED_SPECTRUM` với LISTENER_OPENED = (5, informational), EXEC_TEMP_PATH_UID0 = (20, low); thiết kế `docs/superpowers/specs/2026-09-03-incident-foundation-design.md` cũng ghi các dải 0–9, 10–29, 30–59. Không thay đổi policy/score của sản phẩm để làm test xanh.

Đối chứng ENV-02 đã hoàn tất: full instrument subprocess `RUN-STRICT-FULL-API-20261223T164230.325019Z` có 1.146 PASS/1 FAIL timeout lock-wait/1 SKIP trong 1.423,75 giây. Full không instrument subprocess `RUN-STRICT-FULL-API-20261223T170554.129681Z` có 1.147 PASS/0 FAIL/1 SKIP trong 750,72 giây; CLI và lock-wait đều PASS, không đổi assertion. Đây là xử lý cách đo trong điều kiện tài nguyên hạn chế; không suy ra một lỗi sản phẩm mới từ timeout của lượt đo trước. Giới hạn 15 giây áp dụng từng lệnh/đoạn lock-wait, không phải tổng thời gian cả ca có nhiều subprocess.

## Chạy lại và đọc kết quả

Trong WSL Ubuntu-24.04, dùng tài khoản thường `aegisx-test`:

Một lệnh chạy toàn bộ ba package Python, tiếp tục qua các suite sau kể cả có FAIL, rồi kiểm tra gate và xuất CSV:

```text
python3.12 -B /mnt/d/IT/ITCLASS/KTPM/BTL/AegisX/kiem-thu/scripts/run_strict_all.py --prepare
```

Lệnh này là công cụ chạy lại; các RunID của đợt hiện tại bên trên được chạy theo từng bước, không phải kết quả của việc đã chạy orchestration này. Muốn chạy riêng từng bước:

```text
python3.12 -B /mnt/d/IT/ITCLASS/KTPM/BTL/AegisX/kiem-thu/scripts/prepare_strict_environment.py
python3.12 -B /mnt/d/IT/ITCLASS/KTPM/BTL/AegisX/kiem-thu/scripts/run_strict_tests.py full --suite api --fresh
python3.12 -B /mnt/d/IT/ITCLASS/KTPM/BTL/AegisX/kiem-thu/scripts/run_strict_tests.py supplemental --suite api --fresh
```

Lặp hai lệnh test với `--suite agent` và `--suite launcher`. Không chạy đồng thời hai migration trên cùng database. Driver tạo database API riêng cho mỗi lượt full và không in URL/mật khẩu. Mỗi RunID lưu `run.json`, `console.log`, `junit.xml`, `coverage.json` và báo cáo HTML. Log verbose cho biết từng ca; sau 120 giây không đáp ứng sẽ in stack chẩn đoán. Không thay source/test trong lúc chạy.

`strict_acceptance.py` nhận sáu thư mục run (full + supplemental cho từng suite), đối chiếu hash nguồn và số test gốc, gộp dữ liệu coverage mới, yêu cầu branch/statement/combined >90% và không FAIL/ERROR/SKIP. Exit 1 và `accepted=false` là **chưa đủ điều kiện**, kể cả pytest exit 0. Không lấy coverage lịch sử bù vào coverage mới.

API mặc định không instrument thêm subprocess để không áp overhead đo vào các hợp đồng thời gian CLI/migration 15 giây. Coverage vẫn có `branch=True`, `source` toàn bộ package API, không thêm omit/exclude/no-branch. Nhánh chỉ chạy trong subprocess mà chưa được test trực tiếp vẫn tính là thiếu. Có thể bật `--instrument-subprocesses` để chẩn đoán riêng; không hạ assertion thời gian. Agent/launcher mặc định vẫn đo subprocess như các lượt đã hoàn tất.

## Phần native chưa thể chốt

Người dùng hiện chưa có VM. Các ca native cần máy Linux x86_64 riêng, kernel hỗ trợ BPF/BTF, helper build thật với đúng capabilities, tài khoản thường và tài khoản admin kiểm thử, backend/PostgreSQL riêng, marker VM và consent đúng với workload. Fixture kiểm tra machine-id, môi trường VM, UUID và dữ liệu DB thật; không điền biến môi trường giả để bỏ qua điều kiện.

Tham khảo quy trình sẵn có: `docs/validation/2026-10-28-operational-portability.md`, `docs/validation/2026-10-30-exec-context-transport.md` và các file `test_*native.py`. Lịch sử Fedora/Ubuntu của repo không thay cho lượt kiểm thử mới trên revision hiện tại. Chưa sửa Word hoặc slide để ghi 100% PASS.

Kiểm kê thêm ở môi trường WSL ngày 23/12: chưa có cargo, rustc, clang, bpftool, cc hoặc qemu-system-x86_64 trên PATH. BTF kernel có; KVM chưa truy cập được bằng user kiểm thử. Vì vậy các con số trong bảng là **ba package Python**. Chưa có kết quả mới cho bộ Rust `components/ebpf-helper`, trong đó còn ca native `#[ignore]` cần chạy thật trong VM. Không dùng chữ “toàn dự án 100%” từ riêng bảng Python.

Kiểm tra Windows bằng `strict_host_resources.py`: 8 logical CPU, RAM vật lý 7,92 GiB, RAM khả dụng tại thời điểm đo 0,10 GiB; ổ C còn 7,89 GiB, D còn 17,83 GiB. Đây là ảnh chụp trạng thái tài nguyên, không phải mức tài nguyên cố định và chưa chứng minh nguyên nhân duy nhất của timeout. Chưa tạo thêm VM hoặc đóng ứng dụng/dịch vụ khác của người dùng để lấy RAM.

Newman/Postman Desktop, polling E2E và k6 của hồ sơ cũ vẫn là bằng chứng lịch sử. Đợt này chưa phát hành kết quả nghiệm thu mới cho các bước đó, chưa thay Word/slide/Excel hoặc các file latest của quy trình cũ.

Khi VM đã được chuẩn bị thật và các biến `AEGISX_NATIVE_*` chứa đường dẫn/report/backend hợp lệ, runner có tùy chọn `--native-environment`. Tùy chọn này chỉ giữ các biến cấu hình native cho test; không bỏ decorator, assertion hoặc kiểm tra machine-id/capability. Runner từ chối nếu không có marker disposable hoặc không phải VM thực. Các biến không được ghi ra log. Orchestrator native chạy agent trước API để API có thể đối chiếu report/DB thật; backend và helper phải được thiết lập trước.
