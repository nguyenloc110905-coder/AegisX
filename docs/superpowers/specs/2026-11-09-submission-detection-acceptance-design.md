# AegisX — nghiệm thu phát hiện và bàn giao đồ án Linux

Date: 2026-11-09. Status: **PROPOSED, chưa được duyệt để triển khai**.
Đây là thiết kế sản phẩm/nghiệm thu, không phải báo cáo đã phát hiện mã độc.
User yêu cầu có thể trình bày và kiểm chứng thực tế trong khoảng hai tuần: cách hành vi
hoạt động, phát hiện/báo nhầm, điểm mạnh/yếu, rules, hướng nâng cấp, phản hồi CLI,
cài máy khác và chạy nền. Không mở lại AI hoặc UI.

## 1. Mục tiêu và cách chọn phạm vi

**Product choice chưa chốt:** thiết kế A bên dưới chỉ bảo đảm demo hành vi, chưa đáp ứng
việc nhận diện nhiều mẫu/họ mã độc. Sau khi đối chiếu mong muốn mới nhất, assistant còn
đề xuất phương án B: giữ behavioral telemetry và bổ sung một scanner file read-only với
trusted versioned signatures/hash/YARA cho **mẫu đã biết**. Đây không phải ML, không được
coi generic YARA match là verdict chắc chắn, không auto execute/quarantine/block. Nguồn,
license, chất lượng rulepack, false positives, giới hạn tài nguyên và corpus kiểm chứng
phải được thiết kế/nghiệm thu riêng; EICAR chỉ là testfile, không chứng minh malware coverage.

Nếu user chọn B để phục vụ nhận diện file nhiều nhóm, ưu tiên nó thay vì triển khai đồng
thời chuỗi mới A; các phần claim matrix, VM, operator/maintainer và chạy nền vẫn dùng lại.
Chưa triển khai A hoặc B trước khi chốt lựa chọn và duyệt thiết kế tương ứng. Builder
review ở mục9 chỉ bao phủ A, không phải phê duyệt scanner chưa thiết kế.
Nguồn công cụ đề xuất: [YARA chính thức](https://virustotal.github.io/yara/).

Một người dùng có thể cài bản cố định trên Linux VM được hỗ trợ, tạo các hành vi vô hại
được đặt tên rõ, xem bằng chứng và kết quả, hiểu điều gì hệ thống chưa biết. Hoàn thành
một luồng native Event → Detection → Candidate → Incident → Decision/CLI. Không có
approve/execute/block/kill; phản hồi trước mắt là giải thích và khuyến nghị điều tra.

Các cách đã cân nhắc cho phần hành vi A:

- Chỉ viết bài trình bày các rule đang có: ít rủi ro nhưng chưa nối được luồng Incident.
- **Đề xuất của assistant:** giữ các ca hiện có, bổ sung đúng một chuỗi đủ điều kiện
  điều tra, nghiệm thu cả luồng và việc cài/chạy nền. Tận dụng collector đã có.
- Mở nhiều pack/ML/response cùng lúc: không phù hợp thời hạn hoặc ưu tiên tránh báo oan.

User đã chốt mục tiêu kiểm chứng và bàn giao; điều kiện kỹ thuật/policy cụ thể dưới đây
là đề xuất cần duyệt, không được gán là user đã duyệt. Chỉ một lát cắt triển khai tại một
thời điểm. Không tạo lệnh sản phẩm `aegisx demo` thay cho tính năng thực.

## 2. Sự thật hiện tại đã đối chiếu source

- Main có sáu rule ngữ cảnh: listener opened, temp exec user, temp exec UID0, FD exec,
  zero-link exec và EUID-zero transition. Registry có rule không đồng nghĩa collector
  tùy chọn đang được bật hoặc có coverage trên host.
- eBPF realtime là lifecycle/exec và credential component có consent riêng; network
  hiện so sánh snapshot. SQLite journal giữ Event/offline; API/PostgreSQL lưu phân tích.
- 6A không nâng Candidate confidence low hoặc score <30; production promotion registry
  hiện rỗng. Không sửa ngưỡng này để tạo một Incident cho buổi báo cáo.
- Nhánh cũ `feature/exec-credential-sequence` tại5895ec6 có chuỗi exec→EUID0 low/20.
  Nó không đủ điều kiện Incident. Không nâng score/confidence hoặc bulk-merge nhánh đó.
  Có thể tái sử dụng các kỹ thuật lookup/kiểm tra identity sau khi review diff liên quan.
- 6B tại `feature/decision-policy-foundation`, a004c51 đã test/review, chưa merge/main
  hoặc cài hằng ngày. Nhánh thiết kế này dựa trên nó, không tự merge thay người dùng.
- Native Ubuntu/Fedora trước đây là bằng chứng lịch sử có scope cụ thể, không phải
  nghiệm thu mới của bản bàn giao. Chưa có gói standalone không cần prerequisite.

## 3. Ma trận trình bày bắt buộc

| Ca | Điều có thể chứng minh | Điều không được nói |
| --- | --- | --- |
| Exec vô hại từ thư mục tạm | Path invocation + identity, rule temp tương ứng | Đã nhận diện trojan/dropper hoặc chứng minh file được tải từ mạng |
| FD exec, linked đối chiếu zero-link | Đường gọi FD; metadata cuối cùng link_count0 khi provenance v2 thực sự active | Mọi fileless/injection đều bị bắt; link0 là ý đồ xóa dấu vết |
| Listener loopback hợp lệ | Listener appeared/disappeared giữa snapshot đầy đủ | Phát hiện C2, backdoor, port scan hoặc real-time packet inspection |
| Credential drop/regain hợp lệ | EUID transition của đúng task/namespace | Khai thác lỗ hổng hay leo thang quyền trái phép |
| Chuỗi mới ở mục4 | Hai quan sát cùng incarnation trong cửa sổ ngắn, cần con người xem | Malware verdict, quan hệ nhân quả, cấp phép chặn |

Mỗi ca phải có: mô tả dễ hiểu, nguồn telemetry, điều kiện rule, fixture an toàn, control,
Event/Detection IDs, kỳ vọng trước khi chạy, kết quả thật, lỗi/miss/coverage gap và cleanup.
Không dùng HTTP Event giả làm chứng cứ native. Không dùng ảnh chụp cũ như lượt capture mới.

Các nhóm ransomware, stealer, cryptominer, rootkit, persistence và brute-force có phần
giới thiệu cách hoạt động và **ô coverage chưa có**. Không gắn nhãn “đã detect” chỉ vì một
rule ngữ cảnh có thể trùng hành vi. Không hứa “nhiều họ mã độc phổ biến” hoặc chính xác100%.
Tài liệu threat landscape chỉ phục vụ kiến thức, không chứng minh coverage của AegisX:
[ENISA ETL2025](https://www.enisa.europa.eu/publications/enisa-threat-landscape-2025),
[CISA ransomware guide](https://www.cisa.gov/sites/default/files/publications/CISA_MS-ISAC_Ransomware%20Guide_S508C_.pdf).
Ngày/phạm vi của nguồn phải được ghi; không coi một báo cáo2025 là số liệu thời gian thực.

## 4. Đúng một chuỗi mới: quyền đã quan sát rồi UID0 temp exec

ID đề xuất `CREDENTIAL_ZERO_THEN_TEMP_UID0_V1`, policy
`REVIEW_CREDENTIAL_ZERO_THEN_TEMP_UID0` version1. Không thay chuỗi cũ exec→EUID0.

Chỉ ghép hai Detection trên **hai source Event khác nhau**:

1. `EFFECTIVE_UID_ZERO_TRANSITION`, low/10, source credentials hợp lệ, before.euid!=0,
   after.euid==0, cùng initial user namespace; leader tid==pid và task_start==process_start.
2. `EXEC_TEMP_PATH_UID0`, medium/20, successful exec source `process_ebpf`, reported
   absolute temp path hợp lệ và observed **real UID0**. Không nhầm real UID với EUID.

Revalidate source Event bằng schema/rule hiện hành, kiểm tra ID/device/timestamp/reference
và metadata score/severity đúng; không tin reason text hay rule_id bị gắn thủ công.
Identity bắt buộc đúng `(device_id, boot_id, pid, process_start_time_ns)`; không PID-only,
không polling fallback, không ghép thread/boot/incarnation khác. Namespace before/after
**trong credential Event** phải cùng initial namespace. Exec Event hiện không có user
namespace; không suy luận namespace tại exec giống namespace tại credential completion.
Cùng process identity không loại trừ namespace change ở giữa. Đây là missing context
phải hiện trong reason/giải thích, không phải dữ liệu collector đã chứng minh.

Thứ tự: credential **completion** kernel_event_time_ns <= exec kernel_event_time_ns.
Khoảng cách inclusive <= min(configured correlation_window_seconds,5s). Cấu hình chung
có thể siết xuống1–5s; không mở rộng cap5s của V1 mà không review/version hóa semantics.
Tất cả phép tính bằng integer ns. Wall timestamp phải aware và không lùi, nếu không thì
defer. Không suy luận credential còn liên tục giữ nguyên hoặc file gây ra đổi quyền.

Candidate confidence **medium cho mối liên hệ quan sát**, không cho ý đồ tấn công;
aggregate30 là tổng hai contribution có sẵn, không đổi điểm rule hoặc cộng rule trùng khác.
Chọn cặp hợp lệ sớm nhất trong snapshot evidence được nạp, tie-break bằng UUID; ít nhất
một member là Detection mới. Hai thứ tự giao hàng/offline đều kích hoạt lookup counterpart.
At most ONE immutable Candidate per strategy/canonical process incarnation. First valid
persisted bundle wins; không append/cộng điểm khi exec lặp, không hứa cùng bundle UUID
giữa các lịch sử arrival khác nhau. Việc mất timeline chi tiết là limitation có chủ ý.

Lookup giới hạn32 anchor identities/call,128 relevant Detections/identity với LIMIT129;
vượt giới hạn từ chối toàn savepoint correlation, không cắt bớt rồi báo PASS. Dùng đúng
kernel identity/time để query. Đây là giới hạn materialization, không phải CPU/RAM SLA.
Lỗi xử lý không tự được sửa bằng duplicate-only replay; không thêm reconciliation worker.

Tích hợp loader/strategy mới qua boundary rõ ràng của CorrelationService/registry; giữ
nguyên listener strategy và reason hiện có. Không nhét logic vào HTTP route, không biến
mọi rule match thành Candidate. Có thể tách loader thành module nhỏ, không refactor rộng.

## 5. Promotion và Decision — giữ semantics6A/6B

Policy chỉ nhận đúng strategyV1 và revalidate hai nguồn, identity, window, score30/confidence
medium, association graph đầy đủ/cùng device. Nguồn thiếu/sai/ngoài cửa sổ thì không promote.
Grouping key gồm policy identity/version + canonical process incarnation; tối đa một
Candidate/Incident cho incarnation này, không trộn nhiều process chỉ vì gần thời gian.

Không đổi 6A gate30, severity mapping, status/disposition, risk calculation hay evidence
window3600s. Kết quả theo mapping hiện hữu: OPEN, UNDETERMINED, risk30, severity medium,
confidence medium; lý do “quan sát chuỗi cần xem xét”, không CONFIRMED_THREAT tự động.
Policy threshold30 chỉ cho chuỗi này, không áp dụng listener/zero-link/UID0 đơn lẻ.

Để không register/clear global state giữa các app/test, thêm registry composition factory
riêng và optional registry injection vào IncidentService, giữ default cũ cho caller hiện hữu.
App composition cấp registry có đúng policy mới; không đăng ký policy cho listener cũ.
Đây là thay đổi tích hợp được đề xuất để review, không đổi lifecycle/promotion semantics6A.
Giữ fail-closed khi nhiều policy phù hợp hoặc graph không nhất quán.

Giữ Event/Detection authoritative và savepoint isolation hiện hữu. Correlation/promotion
thất bại vẫn giữ bằng chứng gốc; không báo Incident/Decision thành công nếu COMMIT thất bại.
Không thêm bảng/migration nếu model hiện tại đáp ứng; metadata/index mới chỉ được thêm
khi có bằng chứng yêu cầu, không kèm refactor ngoài phạm vi.

Decision evaluate phải do operator gọi rõ ràng trên Incident UUID đã lưu. Không auto hook
trong ingestion. HUMAN_REVIEW_ONLY v1 → HUMAN_REVIEW/MANUAL_REVIEW, execution_supported=false.
Show là READ ONLY. Không thêm authenticated approval/status mutation hoặc executor trong lát cắt.

## 6. Native fixtures và ý nghĩa “báo nhầm”

Chỉ fixture vô hại trên VM disposable: binary cố định do lab kiểm soát, không payload mạng,
không exploit/ransomware thật, không đụng dữ liệu cá nhân, không SUID install/sudoers edit.
Positive dự kiến: fixture được admin khởi chạy trong guest, drop rồi regain **effective UID**
bằng saved credentials vốn có, sau đó exec bản sao công cụ vô hại từ temp trong cùng leader.
Đây là lấy lại quyền đã được cấp, **không phải khai thác leo thang quyền**. Agent vẫn ordinary
user, Python không chạy root; quyền admin chỉ cho fixed guest fixture trong recipe đã duyệt.

Controls bắt buộc: temp exec user thường; root temp exec không có transition; drop/regain rồi
exec từ /usr/bin; listener hợp lệ; root UID đơn lẻ; kernel identity khác/PID reuse; nonleader;
ngoài5s; ngược thứ tự kernel; thiếu một component/metadata; duplicate/offline/restart.

Một quản trị viên hợp lệ cũng có thể thực hiện đúng toàn bộ chuỗi. Trường hợp đó **vẫn có
review Incident**, nhưng không được gọi là malware/unauthorized hay tự chặn. Ghi riêng
“expected behavioral matches on benign-purpose fixtures”, không tính là mã độc phát hiện
thành công. “Không báo oan” ở đây là không nâng các control không đủ predicate, không
bịa ý đồ và không hành động sai; không phải lời hứa mọi thao tác hợp lệ đều không có cảnh báo.

Đo detected/missed theo từng **named behavior case**, review cases trên benign controls,
unexpected match counts và event loss; không công bố malware accuracy/precision từ fixture
toàn vô hại. Mỗi run lưu exact commit, kernel, arch, runtime mode, consent/health thực,
selected IDs và readback. Không đưa token/raw unrelated telemetry vào Git/báo cáo.

## 7. Cài máy khác, chạy nền và tài liệu học

Mục tiêu nghiệm thu tối thiểu: Ubuntu Server24.04 x86_64 trên VM sạch; ghi exact kernel,
prerequisites Python/uv/container provider/Compose và helper artifacts. CO-RE giảm phụ thuộc
kernel layout nhưng không bảo đảm mọi distro/arch. Không ghi “tải về là chạy trên mọi máy”.
Lặp native controls trên Fedora nếu tài nguyên/thời gian cho phép; không có kết quả thì ghi
chưa kiểm chứng. Không ép unsupported helper/capability thành trạng thái healthy.

Giải thích kiến trúc theo source: Rust/libbpf CO-RE helper quan sát kernel; Python async agent
chuẩn hóa + SQLite journal trước gửi; FastAPI/SQLAlchemy/PostgreSQL nhận và phân tích;
systemd user service chạy nền/restart, CLI chỉ truy vấn nên đóng terminal không đồng nghĩa
dừng agent. Chạy sau logout/reboot cần user service/linger đã được consent và nghiệm thu;
không hứa bằng status enable đơn thuần. Realtime process khác network snapshot, watch5s khác
tần suất capture. Internet mất thì buffer có quota/retention; không bảo đảm không mất mọi dữ liệu.

README ngắn cho người dùng + `docs/aegisx-cli-manual.md` phải có install, doctor, service/status,
realtime/credentials/provenance preflight, xem evidence, evaluate/show, lỗi thường gặp, stop/
disable/uninstall, data location/retention, upgrade/rollback giữ dữ liệu và consent. Không cài
silent privilege. Những thao tác merge/push/update host vẫn là gate riêng.

Bộ trình bày: `docs/submission-guide.md` gồm lời giải thích rules là predicate trên facts,
ví dụ hợp lệ tương tự, claim matrix, command transcript của run thật, điểm mạnh/yếu,
hướng nâng cấp (persistence/auth/network/ML shadow evaluation), operator và maintainer workflows.
Acceptance scripts phục vụ kiểm thử, không thêm command demo hoặc làm giả tín hiệu.

## 8. Tài nguyên, nghiệm thu và thứ tự hai tuần

Host8GB: một VM headless1vCPU/768MiB, cap host1GiB; backend lab trên host với PG160MiB/
API220MiB, không build Rust nặng đồng thời. Trước boot cần MemAvailable>=2500MiB; nếu không
đủ thì báo để đóng ứng dụng, không tự kill process người dùng. Monitor mỗi5s; dưới1000MiB
thì dừng đúng VM/lab thuộc task, giữ disk/evidence và báo, không cố chạy đến đơ máy.
No shared folders/clipboard, mạng hạn chế và chỉ loopback SSH/lab API; dependency provisioning
có thể cần NAT rồi hạn chế lại. Dùng exact VM authorization/identity, không tái dùng token daily.

Thứ tự dự kiến, không phải lời hứa lịch cố định:

1. Đầu kỳ: chốt design; new strategy+policy với pure/SQLite/PostgreSQL tests, CLI evidence.
2. Tiếp: fixture native positive/controls trên Ubuntu; sửa đúng lỗi chặn đường nghiệm thu.
3. Sau: install clean VM, reboot/offline/replay/loss/resource checks; manual+transcript.
4. Cuối kỳ: freeze feature, full verification, rehearsal và rollback/checklist bàn giao.

Không mở pack mới nếu chưa có bản đầu-cuối đã nghiệm thu. Nếu native gate/policy không
đạt trước freeze, giữ tính năng OFF/chưa chứng nhận và trình bày phạm vi hẹp hơn; không
tăng score, đổi semantics hoặc dùng dữ liệu giả để bảo đảm có cảnh báo trên sân khấu.

Tests: RED→GREEN predicate/window1/5s/overflow/bool/clock/namespace/real-vs-effective UID,
đúng/sai source/identity, credential namespace mismatch, exec namespace unknown được ghi
rõ nhưng không bịa namespace equality, mới/cũ/reverse arrival/first-write-wins, cap32/33 và128/129,
replay không nhân đôi/inflate risk, registry app isolation/ambiguous policy, listener regressions,
Event/Detection sống sau failure, exact Candidate/Incident links, Decision reuse/READ ONLY,
không auto execute. Full API+dedicated PG, agent/launcher, Rust nếu bị ảnh hưởng, Ruff/format/
strict types, migration/schema/Compose/foundation/whitespace và review từng task+toàn nhánh.

Thiết kế không tự cho phép bật collector/dịch vụ trên host thật, merge/push hoặc chạy native
fixture trước khi scoped recipe được duyệt. Bản thiết kế cần builder review rồi user duyệt;
implementation plan chỉ được viết sau gate đó. Baseline design workspace:68 pure Decision/
Correlation tests +foundation passed, không phải native acceptance của chuỗi đề xuất.

## 9. Builder check và quyết định trước khi bàn giao thiết kế

Fresh builder review đã đọc toàn bộ bản thiết kế và source liên quan, đưa một câu hỏi
quan trọng: yêu cầu namespace continuity đến exec chưa được telemetry hỗ trợ. Assistant
chọn **thu hẹp bảo đảm theo bằng chứng hiện có**, không thêm namespace vào helper/protocol/
schema trong lát cắt này. Phương án bổ sung telemetry namespace sẽ đáng tin hơn cho một
quyết định host-root/response tương lai nhưng mở rộng scope và native acceptance đáng kể.
Chi phí của lựa chọn hiện tại: không được tuyên bố namespace liên tục, quyền host-root
tại exec, hoặc coi chuỗi là khai thác; benign namespace workflow có thể cần review.
Policy/CLI phải nêu unknown này. User chưa duyệt policy/thiết kế chỉ vì builder đã kiểm tra.
