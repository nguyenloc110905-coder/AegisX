TÓM TẮT 10 DÒNG
1. Khảo sát refs local ngày 2026-11-13; main ở 0737d952031d9514334f0116b165b0941a495cd2, không fetch remote.
2. Có 30 nhánh trước phiên thiết kế, thêm design/dropper-vertical-slice thành31; bảng dưới ghi toàn bộ refs/heads.
3. Có19 worktrees; tên thư mục không luôn trùng tên nhánh đang checkout (§2).
4. Quy mô là delta merge-base(main,branch)→branch, không phải toàn bộ repository hay effort đã bỏ ra (§1).
5. Nhánh đã nằm trong main có delta0, không được tính lại là tính năng còn thiếu hoặc cần merge lại.
6. File-write ở design/ransomware-file-evidence liên quan CAO nhưng chỉ chọn module; không merge nguyên26 file (§3).
7. Exec-credential sequence chỉ tham khảo pattern identity/idempotence; không thêm credential rule vào slice này.
8. Nhánh persistence-snapshot-acceptance +19.358/-10 dòng không cần cho five-stage dropper, đề xuất ĐÓNG BĂNG.
9. Bốn TEST_STRATEGY Candidate có evidence synthetic phù hợp helper integration test, chưa xác định được run tạo chính xác (§4).
10. Không đổi source/worktree khác, không xóa dữ liệu thử, không commit/merge; decisions ở cuối cần người dùng duyệt.

# Việc 5 — Chặn lan man bằng trạng thái ref và provenance

Liên kết thiết kế/telemetry/scoring/acceptance: [vertical-slice-dropper.md](vertical-slice-dropper.md). Những quyết định TÍCH HỢP SỚM / ĐỂ SAU / ĐÓNG BĂNG dưới đây là **đề xuất**, chưa hành động. ĐÓNG BĂNG nghĩa không phát triển/tích hợp vào slice này; không xóa branch hoặc worktree, không vứt dirty changes.

Nhãn: [CODE CÓ] có source tại ref; [ĐÃ COMMIT] có commit, không đồng nghĩa main; [ĐANG BẬT/CHẠY THẬT] cần runtime evidence; [ĐÃ TEST] phải chỉ rõ scope. Mọi branch row dưới chứng minh [ĐÃ COMMIT] theo SHA, **không** tự chứng minh [ĐANG BẬT/CHẠY THẬT] hoặc [ĐÃ TEST]. Thiết kế hiện tại chưa commit và không có source detector mới.

## 1. Inventory nhánh và cách tính

Lệnh read-only đã chạy:

```bash
git for-each-ref --format='%(refname:short)' refs/heads
git worktree list --porcelain
git merge-base main <branch>
git diff --stat <merge-base> <branch>
git diff --numstat <merge-base> <branch>
git log --oneline main..<branch>
```

Trong bảng: `files +add/-del` là tổng `--numstat` từ merge-base tới tip, bao gồm test/docs. Cùng một lịch sử persistence xuất hiện ở nhiều refs: **không cộng các hàng thành effort tổng**. Delta0 nếu branch ancestor main; không có nghĩa mã gốc của nhánh đó chưa từng được viết. Không bao gồm dirty/untracked; root HEAD vẫn main baseline dù mang tên branch thiết kế mới. Bases ký hiệu để đọc gọn:

| Ký hiệu | Full merge-base SHA |
|---|---|
| B1 | 8b3463cdbf7757c0307f26831a3b8dd757105699 |
| B2 | 0faecaee7dfc209a384350c566f3e43756771faf |
| B3 | c1aed3d3ebb547385c330eee42e58fcb71ba86be |
| B4 | 7e1d6b8e9afacc23c798c2155095b13736145428 |
| B5 | c0bd40e107dabad1e03ccdf3057f7aa81ea56a5c |
| B6 | d7f4be806fbe415f3603359d7ec035d96fe31961 |

Tip SHA12 dưới đủ tra ref trong checkout này; `=tip` nghĩa merge-base là chính tip, đã nằm trong main. Liên quan là đối với **một slice five-stage**, không đánh giá chất lượng tổng thể các nhánh.

| Nhánh | Tip SHA12 | Base | Files +add/-del | Liên quan | Đề xuất và lý do |
|---|---|---|---|---|---|
| main | 0737d952031d | =tip | 0 +0/-0 | CAO | TÍCH HỢP SỚM: nền baseline, không merge gì vào lúc thiết kế |
| design/dropper-vertical-slice | 0737d952031d | =tip | 0 +0/-0 | CAO | TÍCH HỢP SỚM: chỉ tài liệu untracked phiên này; code chờ duyệt |
| design/credential-change-foundation | aaecf7e7fc0b | =tip | 0 +0/-0 | THẤP | ĐỂ SAU: đã vào main, không thêm credential vào slice |
| design/human-confirmed-response | 66f5574aae06 | B1 | 3 +367/-0 | KHÔNG | ĐÓNG BĂNG: response ngoài phạm vi |
| design/ransomware-file-evidence | 62d1ec491d1d | B2 | 26 +2874/-0 | CAO | TÍCH HỢP SỚM có chọn lọc: write/identity/scope, không ransomware rule/docs toàn nhánh |
| design/submission-detection-acceptance | 5f67dd0869ae | B1 | 35 +4745/-5 | TRUNG BÌNH | ĐỂ SAU: tham khảo acceptance, không cần decision/response dependency |
| docs/persistence-systemd-compatibility | 5c22a2e28cb4 | B3 | 79 +17281/-10 | KHÔNG | ĐÓNG BĂNG: systemd persistence không cung cấp W/M/N/U |
| docs/persistence-verifier-design | 86000b2320da | B3 | 63 +12532/-10 | KHÔNG | ĐÓNG BĂNG: verifier khác mục tiêu |
| feature/background-service | 3e665f5ebb94 | =tip | 0 +0/-0 | CAO | ĐỂ SAU ở cấp nhánh: đã ở main, tái dùng service không merge lại |
| feature/cli-first | 4006181122f2 | =tip | 0 +0/-0 | TRUNG BÌNH | ĐỂ SAU ở cấp nhánh: đã main, chỉ sửa formatter scoped ở phiên cuối |
| feature/credential-change-foundation | 6f42c884106a | =tip | 0 +0/-0 | THẤP | ĐỂ SAU: đã main, không bật consent mới |
| feature/decision-policy-foundation | a004c51bc7a3 | B1 | 33 +4355/-5 | KHÔNG | ĐÓNG BĂNG: decision/response không cần để sinh Incident |
| feature/detection-demo | c1aed3d3ebb5 | =tip | 0 +0/-0 | TRUNG BÌNH | ĐÓNG BĂNG nhánh cũ: bảo toàn dirty demo, không dùng bypass làm detector |
| feature/exec-credential-sequence | 5895ec61b64e | B4 | 16 +1079/-28 | TRUNG BÌNH | ĐỂ SAU: tham khảo bounded identity/sequence, không tích hợp thêm rule credential |
| feature/exec-file-provenance | 6b1c62ff2094 | =tip | 0 +0/-0 | CAO | ĐỂ SAU ở cấp nhánh: đã main; sửa version hiện tại trong slice, không merge lại |
| feature/exec-unlinked-detection | d7f4be806fbe | =tip | 0 +0/-0 | TRUNG BÌNH | ĐỂ SAU: zero-link exec là context, không thay successful unlink stage |
| feature/persistence-evidence | bbdb88e6a2db | B3 | 50 +9763/-10 | KHÔNG | ĐÓNG BĂNG: persistence evidence khác file-operation stream |
| feature/persistence-native-verifier | 2d516ffba9ea | B3 | 73 +15464/-10 | KHÔNG | ĐÓNG BĂNG: native persistence verifier ngoài chain |
| feature/persistence-observation-worker | cae5d6bfc1eb | B3 | 61 +12133/-10 | KHÔNG | ĐÓNG BĂNG: không lấy worker persistence để lấp telemetry gap |
| feature/persistence-process-observer | d36dab023e5a | B3 | 57 +11187/-10 | KHÔNG | ĐÓNG BĂNG: observer khác semantics successful W/M/N/U |
| feature/persistence-sandbox-verifier | 366228640919 | B3 | 53 +10380/-10 | KHÔNG | ĐÓNG BĂNG: sandbox verifier không simulator dropper |
| feature/persistence-snapshot-acceptance | 6692c9f3af70 | B3 | 91 +19358/-10 | KHÔNG | ĐÓNG BĂNG: lý do cụ thể §3, không merge19k dòng |
| feature/persistence-systemd-profiles | 956523707d1b | B3 | 86 +18161/-10 | KHÔNG | ĐÓNG BĂNG: systemd profiles không thuộc five-stage chain |
| feature/persistence-verifier-coordinator | 599c310044ad | B3 | 77 +16797/-10 | KHÔNG | ĐÓNG BĂNG: coordination ngoài scope |
| feature/persistence-verifier-hardening | 53c985b6abd8 | B3 | 78 +17040/-10 | KHÔNG | ĐÓNG BĂNG: hardening feature chưa chọn, không dependency của slice |
| feature/persistence-verifier-installation | 485f93e5af8a | B3 | 87 +18682/-10 | KHÔNG | ĐÓNG BĂNG: installation pipeline persistence khác sensor mới |
| feature/realtime-process-telemetry | d4463c8b7898 | =tip | 0 +0/-0 | CAO | ĐỂ SAU ở cấp nhánh: đã main, dùng lifecycle hiện có |
| fix/helper-ack-test | cb7112434f7d | =tip | 0 +0/-0 | CAO | ĐỂ SAU ở cấp nhánh: đã main, giữ ACK guarantees và thêm regression tests |
| fix/schema-constraint-alignment | 00b7a6ee609f | =tip | 0 +0/-0 | TRUNG BÌNH | ĐỂ SAU ở cấp nhánh: đã main, không reapply migration cũ |
| rescue/ai-work-20260910 | 5f995526c957 | B5 | 48 +3025/-479 | THẤP | ĐÓNG BĂNG: nhiều rule/AI/decision cũ ngoài scope, không bulkmerge |
| test/detection-v1-vm | f48c1e429a19 | B6 | 21 +1625/-35 | TRUNG BÌNH | ĐỂ SAU: tham khảo VM acceptance; không nhập credential chain hay gọi VM cũ là proof slice mới |

## 2. Map19 worktrees và dirty state cần bảo toàn

Lệnh `git worktree list --porcelain` cho mapping dưới. Đường dẫn tương đối từ repository; root đang là nhánh mới. Worktree không có dirty tracked được ghi “tracked sạch”, không dùng điều đó làm kết luận runtime đã cài đúng ref.

| Worktree | Branch thực tế | Ghi chú quan sát |
|---|---|---|
| . | design/dropper-vertical-slice | Có dirty/untracked từ trước, xem dưới; hai docs mới phiên này chưa commit |
| .worktrees/background-service | feature/background-service | tracked sạch |
| .worktrees/cli-first | feature/cli-first | tracked sạch |
| .worktrees/credential-change-design | design/credential-change-foundation | tracked sạch |
| .worktrees/credential-change-foundation | feature/credential-change-foundation | tracked sạch |
| .worktrees/detection-demo | feature/detection-demo | 3 modified tracked +2 untracked test |
| .worktrees/detection-v1-vm | test/detection-v1-vm | tracked sạch |
| .worktrees/exec-credential-sequence | feature/exec-credential-sequence | tracked sạch |
| .worktrees/exec-file-provenance | feature/exec-unlinked-detection | Tên thư mục KHÔNG phải branch hiện tại |
| .worktrees/helper-ack-test | fix/helper-ack-test | tracked sạch |
| .worktrees/persistence-evidence | feature/persistence-evidence | docs/detection-coverage-research.md modified |
| .worktrees/persistence-observation-worker | feature/persistence-snapshot-acceptance | Tên thư mục KHÔNG phải branch hiện tại |
| .worktrees/persistence-process-observer | feature/persistence-process-observer | tracked sạch |
| .worktrees/persistence-sandbox-verifier | feature/persistence-sandbox-verifier | tracked sạch |
| .worktrees/ransomware-evidence-design | design/ransomware-file-evidence | tracked sạch |
| .worktrees/realtime-process-telemetry | feature/realtime-process-telemetry | tracked sạch |
| .worktrees/response-foundation-design | feature/decision-policy-foundation | Tên thư mục KHÔNG phải branch hiện tại |
| .worktrees/schema-constraint-alignment | fix/schema-constraint-alignment | tracked sạch |
| .worktrees/submission-detection-acceptance | design/submission-detection-acceptance | tracked sạch |

Root trước tạo hai tài liệu đã có modified `docs/aegisx-cli-manual.md`, `docs/progress.md`, `docs/superpowers/specs/2026-09-28-realtime-process-telemetry-foundation-design.md`; untracked các tài liệu báo cáo/roadmap/coverage, `labs/safe-behaviors/`, `scripts/watch-processes.py`, `scripts/test_watch_processes.py`, `scripts/demo-concurrent.py`. Không stage, sửa hoặc xóa chúng trong phiên này.

Ở detection-demo: modified `scripts/validate-execution-safely.py`, `tools/launcher/src/aegisx_launcher/{cli.py,runtime.py}`; untracked `apps/api/tests/test_execution_demo.py`, `tools/launcher/tests/test_demo.py`. Đã `git -C <path> status --short` để đọc, không chạy demo/bypass hay sửa worktree đó.

## 3. Quyết định tích hợp tối thiểu

### File-write: lấy module, không lấy tên tính năng

[CODE CÓ][ĐÃ COMMIT] Nhánh F `62d1ec491d1d` có đúng core6 files705 dòng: BPF `.c/.h`, build.rs, src/lib.rs, src/file_writes.rs, tests/file_writes.rs. File identity2 files243 dòng, directory scope2 files377 dòng; tổng10 files1325 dòng, đo `git diff --numstat B2 design/ransomware-file-evidence -- components/ebpf-helper`. Native example472 dòng và oracle lab242 dòng riêng. Bằng chứng semantics/gate nằm ở [vertical-slice-dropper.md §2](vertical-slice-dropper.md#2-telemetry-gap-từ-primitive-đến-evidence).

[ĐÃ TEST — lịch sử] Báo cáo `docs/validation/2026-11-12-file-write-native-feasibility.md` ở F chỉ chứng minh basic synchronous writes trên một VM6.8/ext4, cap/scope rõ. [ĐANG BẬT/CHẠY THẬT] backend này **chưa** chạy trong helper main; source tự ghi dormant (`components/ebpf-helper/src/file_writes.rs:1,74–75` ở F). Không nhập docs ransomware/rules khác; chưa có patch chmod/unlink/TCP để reuse từ nhánh đó.

### Persistence19k: vì sao KHÔNG tích hợp

Delta `B3..feature/persistence-snapshot-acceptance`:91 files +19358/-10. Nó là một chuỗi phát triển persistence observation/verifier/systemd profiles, không phải successful file write→chmod→exec→connect→unlink telemetry đã chọn. Tích hợp sẽ mang schema/worker/native-verifier/install/test surface không cần để lấp những gap ở §2 thiết kế. Không có lý do dependency đã được chứng minh cho slice để chấp nhận91 file. Vì vậy đề xuất **ĐÓNG BĂNG tất cả persistence refs trong slice này**, không phủ nhận giá trị ở milestone khác; không xóa công việc cũ.

### Sequence cũ và test VM

`git log main..feature/exec-credential-sequence`:5 commits gồm `eb9ab3c` design, `a4b7c46` exact sequence evaluation, `9a4cd5a` persistence bounded evidence, `ade0595` verification notes, `5895ec6` explicit VM gate. Có thể tham khảo pattern nhưng predicate credential không nằm chuỗi này. `test/detection-v1-vm` có commit test integration `798c4c8`/`6c07fd4` và acceptance notes `f48c1e4`, không chứng minh native hooks file/mode/unlink/TCP mới. Không bulkmerge hai nhánh chỉ vì chúng có chữ sequence/VM.

## 4. Bốn Candidate TEST_STRATEGY: truy nguồn có giới hạn

### 4.1 Query thật, không xóa dữ liệu

[ĐANG BẬT/CHẠY THẬT] SELECT trong PostgreSQL transaction READ ONLY ngày2026-11-13 thấy **4 rows**, tất cả strategy TEST_STRATEGY, confidence high, aggregate_score40, reason=test. Source Event của cả4 có event_type/source=`test`, data `{}`, executable/PID NULL; Detection TEST_RULE, score_contribution40, reason=test. Đây là synthetic evidence, không host attack evidence. Cột đúng là score_contribution (`models/detection.py:31`), không có d.score; query đầu nhầm cột đã lỗi read-only và được sửa để đọc, không thay schema/dữ liệu.

| Candidate ID | created_at UTC 2026-09-04 | Device ID | Event ID | Detection ID |
|---|---|---|---|---|
| 0e704534-4ff6-4262-91ef-39e4505b3f88 | 06:59:05.110059 | 15d70d75-9c67-4f78-8ba9-7cce373f3caa | 0a5124ed-ddd2-4b78-8edf-dc3c44a1fa9f | 7e5b2de0-3405-42df-ac13-4b3909a5df93 |
| 93eb5a86-ea7f-4608-abae-ea1ccc7fbaac | 06:59:05.135833 | 15d70d75-9c67-4f78-8ba9-7cce373f3caa | e36506a0-4101-4c9e-b752-43d4c624c459 | f048d2f8-ab20-4f44-a65d-b9fc885650b3 |
| 2a7c3f94-61fc-4ee4-a7ee-3ff3e9236402 | 07:00:29.948405 | 7372cd10-efe9-44c2-9f07-6f2511503101 | 9393febb-c820-4256-bee9-c66990178ec7 | bcfadc79-dd8b-45f6-97e0-929bba290f47 |
| 5d1bcd70-dcba-445c-8ba5-4c64020b5b43 | 07:00:29.978668 | 7372cd10-efe9-44c2-9f07-6f2511503101 | bf0af23e-7090-461d-92bb-ed1cd836ed01 | ddba9797-00b0-4c39-8cc4-64bf7eb2c9fe |

Device thứ nhất external_id `dev-a7b4b2cd-adcf-4f07-b1b6-ee189cc2adf6`, thứ hai `dev-e29dce78-ae10-48b6-bb82-69e35e24b3ab`; cả hai name=T, os_version=1, kernel=1. Không query/in token_digest.

SQL tái lập (đọc DB đang chạy, không dùng test runner):

```sql
BEGIN TRANSACTION READ ONLY;
SELECT c.id,c.device_id,c.correlation_key,c.created_at,c.confidence,
       c.aggregate_score,c.reason,d.external_id,d.name,d.kernel
FROM correlation_candidates c JOIN devices d ON d.id=c.device_id
WHERE c.strategy_id='TEST_STRATEGY' ORDER BY c.created_at,c.id;
SELECT c.id candidate_id,e.id event_id,e.event_type,e.source,e.data,
       e.executable,e.process_id
FROM correlation_candidates c
JOIN correlation_candidate_events x ON x.candidate_id=c.id
JOIN events e ON e.id=x.event_id WHERE c.strategy_id='TEST_STRATEGY';
SELECT c.id candidate_id,d.id detection_id,d.rule_id,d.score_contribution,d.reason
FROM correlation_candidates c
JOIN correlation_candidate_detections x ON x.candidate_id=c.id
JOIN detections d ON d.id=x.detection_id WHERE c.strategy_id='TEST_STRATEGY';
ROLLBACK;
```

### 4.2 Source gần nhất và ranh giới kết luận

[CODE CÓ][ĐÃ COMMIT] `apps/api/tests/integration/test_postgres_incident_full.py:110–177`: `_make_device()` tạo `dev-{uuid4()}`, name T/version1/kernel1; `_make_candidate()` tạo Event test/data{}, TEST_RULE score40, TEST_STRATEGY high reason test và random correlation key. Mẫu của cả4 rows **phù hợp chính xác kiểu fixture** này. File đó có các session.commit() thực (`:278,285,345,383,432...`), cho thấy test được trỏ vào DB nào thì có thể để dữ liệu tồn tại trong DB đó. Đây là source-level explanation, không bằng chứng ai đã chạy lệnh nào ngày09-04.

Không gán nhầm sang `tests/integration/test_postgres_incident.py:67–74,105–175`: test đó dùng `test-device-*`, name Test Device và keys sha256(cand1/cand2), Candidate thứ hai score30/TEST_RULE_2. Query bốn rows có random keys/score40/TEST_RULE đều không khớp pattern đó. Đối chiếu SHA256(cand1)=`c4c1d611edf69a251edbb091082bdc3004b8386975599ca840e5b72e86476556`, SHA256(cand2)=`347b2359811edd68fe236eddc0369e76a336f03d345c2d980c5234cb6ff2a59a`; không phải keys đang có.

`docs/progress.md:1091–1105` đã ghi audit READ ONLY ngày2026-09-22: hai Candidate cuối liên kết Incident `2452dff1-202a-4bba-95d9-fe60fbe4a85c`, TEST_ELIGIBLE/v1 và evidence test. Đây là tài liệu lịch sử có UUID khớp, không phải log tạo row. Không dùng nó chứng minh detector production tự sinh Incident hôm nay.

`rg` trên `apps/api/alembic` không tìm TEST_STRATEGY/4UUID. Tra `docs/validation`, tests và progress tìm được fixture/progress trên, chưa có manifest run chứa4UUID. `journalctl --user -u aegisx.service --since '2026-09-04 13:55:00' --until '2026-09-04 14:05:00' --no-pager -o short-iso` → `-- No entries --` (timezone máy +07). Không coi không có journal của service là bằng chứng không từng chạy pytest ngoài service; log có thể không giữ từ ngày đó.

**Kết luận nguồn tạo chính xác của từng row: chưa xác định.** Có căn cứ synthetic fixture-compatible, không có run command/pytest nodeid/commit-at-run/log UUID để chứng minh test case cụ thể hay người tạo. Không dọn DB trong phiên này. `apps/api/tests/conftest.py:7–21` hiện chặn test URL có database tên aegisx; guard hiện tại không cho biết test tháng09-04 đã dùng guard hay target nào.

## ĐIỀU CHƯA BIẾT / CHƯA KIỂM CHỨNG

- Inventory chỉ refs local; không fetch, chưa biết remote refs mới hơn hoặc mã ngoài refs đã khảo sát.
- Không benchmark/retest các nhánh trong phiên này. Delta lines là git stats, không điểm chất lượng hay phần trăm hoàn thành.
- Chưa có permission/native acceptance cho hooks mới trên host7.2.8 hoặc file identity tmpfs/Btrfs; lấy module không đủ chứng minh triển khai được.
- Chưa xác định run/test case/commit/người tạo chính xác4Candidate; fixture pattern và lịch sử UUID là bằng chứng một phần, không attribution đầy đủ.
- Dirty changes cũ còn nguyên; “đóng băng” không có nghĩa đã bỏ/xóa/commit chúng.

## CÂU HỎI TÔI CẦN NGƯỜI DÙNG QUYẾT ĐỊNH

1. Có duyệt chỉ chọn write/identity/scope từ nhánh F và đóng băng persistence/response/rescue cho slice này? **Khuyến nghị:** có; không merge nguyên nhánh lớn.
2. Native đầu dùng VM ext4 `/tmp` hay phải làm ngay cả tmpfs/Btrfs ba roots? **Khuyến nghị:** VM ext4 trước, ghi rõ giới hạn; chỉ mở host sau adapter và acceptance riêng.
3. Có giữ4Candidate test nguyên trạng, tách chúng khỏi số liệu detector thay vì xóa ngay? **Khuyến nghị:** giữ, không tính production evidence; việc dọn dữ liệu là yêu cầu riêng sau này.
4. Có duyệt plan file consent/sensor/sequence/scoring/measurement theo từng checkpoint ở tài liệu chính, không triển khai trước khi duyệt? **Khuyến nghị:** duyệt P0/P1 trước, giữ policy default off cho tới khi có số đo và xử lý benign ambiguity.
