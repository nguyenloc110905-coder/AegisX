# BÁO CÁO KIỂM THỬ PHẦN MỀM — HỆ THỐNG AegisX

**Trường ĐH Giao thông Vận tải – Phân hiệu TP.HCM**
Môn: Kiểm thử phần mềm
Sinh viên: Nguyễn Lộc — MSSV 6451071043 — Lớp CQ.64.CNTT
Hệ thống được kiểm thử: **AegisX** — phát hiện hành vi mã độc trên Linux (EDR)

> Ghi chú phạm vi trung thực: báo cáo này kiểm thử phần **engine phát hiện, chấm điểm,
> nhận dạng dòng lệnh và API telemetry** của AegisX. Mọi số liệu trong báo cáo đều lấy từ
> lần chạy thật trên máy (pytest, Newman, coverage); tập dữ liệu thô kèm trong
> `docs/testing/data/`. Không có mã độc thật nào được thực thi — các ca "độc" chỉ là
> **chuỗi dòng lệnh dạng metadata** đưa vào bộ nhận dạng.

---

## MỞ ĐẦU

AegisX là một hệ thống giám sát hành vi để phát hiện dấu hiệu mã độc trên Linux: thu
thập sự kiện tiến trình/ mạng (agent + eBPF), chấm điểm mức độ nguy hiểm theo bộ luật,
tương quan thành chuỗi tấn công, cảnh báo và (tùy chọn) chặn đảo ngược. Vì một quyết
định sai của hệ thống an ninh có hậu quả lớn — bỏ sót thì nguy hiểm, báo nhầm/chặn nhầm
thì phiền người dùng — nên **độ đúng đắn của logic chấm điểm và nhận dạng là yêu cầu bắt
buộc**. Báo cáo áp dụng các kỹ thuật kiểm thử hộp đen (giá trị biên, bảng quyết định,
phân vùng tương đương), kiểm thử API (Postman/Newman) và đo độ bao phủ mã (hộp trắng) để
chứng minh logic này hoạt động đúng tại các biên và trong các tổ hợp quan trọng.

---

## CHƯƠNG 1. TỔNG QUAN VỀ KIỂM THỬ

### 1.1 Kiểm thử phần mềm là gì?
Kiểm thử phần mềm là quá trình thực thi phần mềm với mục đích **tìm ra lỗi** và cung cấp
bằng chứng khách quan rằng phần mềm đáp ứng yêu cầu. Kiểm thử không chứng minh "không còn
lỗi", mà làm giảm rủi ro xuống mức chấp nhận được bằng cách chọn các ca kiểm thử đại diện.

### 1.2 Các loại lỗi trong kiểm thử phần mềm

| Thuật ngữ | Ý nghĩa |
|---|---|
| Error (sai sót) | Hành động sai của con người (lập trình viên hiểu/viết sai). |
| Fault/Defect (khiếm khuyết) | Biểu hiện của error trong mã nguồn (dòng lệnh sai). |
| Failure (thất bại) | Khi fault được thực thi làm hệ thống cho kết quả sai so với kỳ vọng. |

Trong AegisX, ví dụ thực tế: logic đọc argv dùng `bprm->p` (fault) → khi chạy trả argv
rỗng (failure) → bỏ sót tiến trình (xem Phụ lục A — Nhật ký lỗi).

### 1.3 Các mức kiểm thử

| Mức | Đối tượng | Trong AegisX |
|---|---|---|
| Đơn vị (Unit) | Hàm/lớp riêng lẻ | `severity_for_score`, `calculate_behavior_risk`, từng luật |
| Tích hợp (Integration) | Nhiều thành phần ghép | API + PostgreSQL (ingest telemetry → phát hiện → incident) |
| Hệ thống (System) | Toàn hệ thống qua giao diện ngoài | CLI `aegisx scan` / `aegisx live`, API qua HTTP |
| Chấp nhận (Acceptance) | Theo kịch bản người dùng | Demo chặn tái lập được (auto-freeze, chặn file) |

### 1.4 Các loại kiểm thử
- **Kiểm thử chức năng:** đúng hành vi theo đặc tả (mức severity, mã trạng thái HTTP).
- **Kiểm thử phi chức năng:** độ chính xác phát hiện (recall/false-positive), độ trễ.
- **Kiểm thử hồi quy:** chạy lại toàn bộ test sau mỗi thay đổi (1.124 test API).

### 1.5 Các kỹ thuật kiểm thử
- **1.5.1 Hộp đen:** chỉ dựa trên đầu vào/đầu ra. Dùng Giá trị biên (BVA), Phân vùng
  tương đương (EP), Bảng quyết định. Đây là kỹ thuật chính của báo cáo.
- **1.5.2 Hộp trắng:** dựa trên cấu trúc mã. Dùng đo **độ bao phủ dòng** bằng
  pytest-cov (Chương 7).
- **1.5.3 Hộp xám:** kết hợp — ví dụ thiết kế ca API từ hiểu biết sơ đồ ràng buộc
  Pydantic nhưng kiểm qua HTTP bên ngoài.

---

## CHƯƠNG 2. KIỂM THỬ API VỚI POSTMAN

### 2.1 Tổng quan về API
API (Application Programming Interface) là giao diện để các thành phần phần mềm trao đổi
dữ liệu. AegisX agent gửi telemetry về máy chủ qua **REST API trên HTTP**, dùng JSON.

### 2.2 RESTful API trong AegisX
Dùng động từ HTTP + mã trạng thái: `POST` tạo tài nguyên (201/202), lỗi xác thực 401,
lỗi dữ liệu 422. Các endpoint:

| Endpoint | Method | Ý nghĩa | Mã thành công |
|---|---|---|---|
| `/health/live` | GET | Dịch vụ còn sống | 200 |
| `/health/ready` | GET | Dịch vụ + DB sẵn sàng | 200 |
| `/api/v1/devices/register` | POST | Đăng ký thiết bị, cấp token | 201 |
| `/api/v1/telemetry/events` | POST | Nhận lô sự kiện (cần Bearer token) | 202 |

### 2.3 Tổng quan kiểm thử API
Kiểm thử API gửi request thật tới dịch vụ đang chạy và khẳng định (assert) trên response
(mã trạng thái, thân, thời gian). Khác kiểm thử đơn vị ở chỗ đi qua toàn bộ lớp mạng,
xác thực, serialize và DB thật.

### 2.4 Công cụ Postman/Newman
Dùng **Postman Collection** (khai báo request + script kiểm thử) và chạy bằng **Newman**
(bộ chạy dòng lệnh của Postman) để tự động hoá và nhúng vào CI. Collection của báo cáo:
`docs/testing/postman/AegisX-API.postman_collection.json`. Chi tiết kết quả: Chương 6–7.

---

## CHƯƠNG 3. KIỂM THỬ TỰ ĐỘNG (THAY SELENIUM BẰNG pytest + CLI)

### 3.1 Vì sao không dùng Selenium
Bài mẫu dùng Selenium để tự động hoá **giao diện web**. AegisX **không có giao diện web
cho người dùng cuối** — `apps/web` hiện chỉ có README, chưa có màn hình. Sản phẩm vận hành
qua **dòng lệnh (CLI)** và **API**. Vì vậy, thay cho Selenium, báo cáo dùng:

- **pytest** làm khung kiểm thử tự động (đơn vị + tích hợp), tương đương vai trò "bộ chạy
  test script" của Selenium/IntelliJ trong bài mẫu;
- **Newman** cho tự động hoá API (Chương 2, 6, 7);
- **Kiểm thử CLI**: chạy lệnh thật `aegisx scan` / `aegisx live` và khẳng định trên đầu
  ra + mã thoát (thay cho thao tác trên màn hình).

> **Kiến nghị gửi giảng viên:** do hệ thống không có web UI, xin phép thay yêu cầu
> Selenium bằng kiểm thử tự động CLI + API như trên. Nếu cần minh hoạ Selenium, có thể bổ
> sung một web UI mỏng ở giai đoạn sau rồi viết script Selenium cho nó.

### 3.2 So sánh tự động vs thủ công

| Tiêu chí | Tự động (pytest/Newman) | Thủ công |
|---|---|---|
| Tốc độ lặp lại | Rất nhanh (1.124 test ~28s) | Chậm |
| Hồi quy | Chạy mỗi lần sửa mã | Khó duy trì |
| Phù hợp | Logic ổn định, nhiều ca biên | Khám phá, demo trực quan |

Báo cáo dùng thủ công cho các **demo chặn** (auto-freeze, chặn file — `docs/blocking.md`)
và tự động cho engine + API.

---

## CHƯƠNG 4. GIỚI THIỆU HỆ THỐNG AegisX

AegisX gồm các khối:
- **Agent + eBPF** (Rust, `components/ebpf-helper`): bắt sự kiện exec trong nhân, lấy
  **argv ngay tại `sched_process_exec`** nên không bị "đua" với tiến trình ngắn.
- **API máy chủ** (Python/FastAPI, `apps/api`): nhận telemetry, chạy **engine phát hiện**,
  tương quan, tạo incident; lưu PostgreSQL.
- **Engine phát hiện** (`detection/`): bộ luật dòng lệnh (22 luật), ánh xạ điểm→mức
  (`severity.py`), tổ hợp rủi ro đa chiều (`behavior_risk.py`).
- **CLI điều hành** (`operator/`): `aegisx scan` (quét tĩnh file), `aegisx live` (giám sát
  + phản hồi), `scan-watch` (chặn file on-access), `notify` (cảnh báo desktop).

Các chức năng được kiểm thử (đặt mã FN_001…FN_006) liệt kê ở Chương 5 và Phụ lục A.

---

## CHƯƠNG 5. LẬP KẾ HOẠCH KIỂM THỬ

### 5.1 Giới thiệu
**Phạm vi (các chức năng — mã FN):**

| Mã | Chức năng | Thành phần |
|---|---|---|
| FN_001 | Ánh xạ điểm → mức severity | `detection/severity.py` |
| FN_002 | Tổ hợp rủi ro đa chiều (+10) | `detection/behavior_risk.py` |
| FN_003 | Nhận dạng dòng lệnh (22 luật) | `detection/rules/command_line.py` |
| FN_004 | API đăng ký thiết bị | `api/devices.py` |
| FN_005 | API nhận telemetry | `api/telemetry.py` |
| FN_006 | Health check | `api/health.py` |

**Mục tiêu:** chứng minh logic chấm điểm đúng tại mọi biên mức; chính sách +10 đúng theo
bảng quyết định; bộ nhận dạng khớp đúng vùng độc và 0 báo nhầm ở vùng lành; API trả đúng
mã trạng thái cho luồng chuẩn và các ca lỗi.

### 5.2 Chiến lược kiểm thử
- **5.2.1 Xây dựng ca:** từ đặc tả (bands severity, chính sách +10, hợp đồng HTTP) sinh ca
  bằng BVA / EP / bảng quyết định.
- **5.2.2 Phương pháp:** tester viết ca → tự động hoá bằng pytest (engine) và Newman (API)
  → xuất báo cáo PASS/FAIL và độ bao phủ.
- **5.2.3 Thứ tự ưu tiên:** engine (lõi) trước → API sau → demo hệ thống.
- **5.2.4 Tiêu chuẩn:** hoàn thành phạm vi; mọi lỗi từ mức trung bình trở lên đã sửa và
  kiểm lại (xem Nhật ký lỗi, Phụ lục A).
- **5.2.5 Điều kiện thành công:** 100% ca đã thiết kế PASS; độ bao phủ lõi đạt mục tiêu.
- **5.2.6 Điều kiện tái kiểm:** chạy lại toàn bộ suite sau mỗi commit.

### 5.3 Tài nguyên sử dụng — **Bảng 5.1**

| Hoạt động | Công cụ | Nhà cung cấp |
|---|---|---|
| Khung kiểm thử tự động (engine) | pytest 8.x | pytest-dev |
| Đo độ bao phủ mã | pytest-cov / coverage 7.x | nedbat |
| Kiểm thử API | Postman Collection + Newman | Postman Inc. |
| Môi trường chạy API | FastAPI + Uvicorn + PostgreSQL | — |
| eBPF/agent test | cargo test (Rust) | Rust project |
| Quản lý ca & viewpoint | Excel (.xlsx) | Microsoft |
| Soạn báo cáo | Word (.docx) | Microsoft |

### 5.4 Kết quả mong muốn
Toàn bộ 44 ca kiểm thử thiết kế (36 engine + 8 API) PASS; bộ hồi quy không hỏng; độ bao
phủ các module lõi ≥ 90%.

---

## CHƯƠNG 6. PHÂN TÍCH VÀ THIẾT KẾ CA KIỂM THỬ

> Toàn bộ cột "Thực tế" bên dưới là kết quả **chạy thật** bộ sinh dữ liệu
> `docs/testing/gen_engine_testcases.py` trên engine AegisX và Newman trên API live.
> Bảng chi tiết dạng Excel: `docs/testing/excel/`.

### 6.1 FN_001 — Giá trị biên (BVA) cho `severity_for_score`

**Mô tả đầu vào:**

| No. | Item | Type | Required | Miền hợp lệ |
|---|---|---|---|---|
| 1 | score | int | Có | 0..100 (int thuần, không bool/float) |

**Các ngưỡng mức:** informational [0,10), low [10,30), medium [30,60), high [60,80),
critical [80,100]. BVA chọn giá trị **ngay dưới / ngay tại** mỗi ngưỡng và biên miền.

| ID | Đầu vào | Kỳ vọng | Thực tế | Status |
|---|---|---|---|---|
| TC-SEV-01 | -1 | ValueError | ValueError | PASS |
| TC-SEV-02 | 0 | informational | informational | PASS |
| TC-SEV-03 | 9 | informational | informational | PASS |
| TC-SEV-04 | 10 | low | low | PASS |
| TC-SEV-05 | 29 | low | low | PASS |
| TC-SEV-06 | 30 | medium | medium | PASS |
| TC-SEV-07 | 59 | medium | medium | PASS |
| TC-SEV-08 | 60 | high | high | PASS |
| TC-SEV-09 | 79 | high | high | PASS |
| TC-SEV-10 | 80 | critical | critical | PASS |
| TC-SEV-11 | 100 | critical | critical | PASS |
| TC-SEV-12 | 101 | ValueError | ValueError | PASS |
| TC-SEV-13 | True (bool) | ValueError | ValueError | PASS |
| TC-SEV-14 | 59.9 (float) | ValueError | ValueError | PASS |

**Kết quả: 14/14 PASS.**

### 6.2 FN_002 — Bảng quyết định cho `calculate_behavior_risk`

Luật: điểm = **max theo từng chiều hành vi**; nếu chiều mạnh nhất ≥ 80 **và** có ≥ 2 chiều
độc lập thì + 10 (trần 100).

| Đk1: mạnh nhất ≥ 80 | Đk2: ≥ 2 chiều độc lập | Hành động | ID đại diện |
|---|---|---|---|
| F | — | trả max | TC-RISK-03 |
| T | F (cùng 1 chiều) | trả max (không +10) | TC-RISK-06, TC-RISK-11 |
| T | T | trả min(100, max+10) | TC-RISK-05, TC-RISK-10 |

| ID | Điều kiện | Kỳ vọng | Thực tế | Status |
|---|---|---|---|---|
| TC-RISK-01 | Rỗng (không detection) | 0 | 0 | PASS |
| TC-RISK-02 | 1 chiều mạnh (shell 90) | 90 | 90 | PASS |
| TC-RISK-03 | 1 chiều yếu (history 35) | 35 | 35 | PASS |
| TC-RISK-04 | 2 chiều, mạnh nhất <80 (35+60) | 60 | 60 | PASS |
| TC-RISK-05 | 2 chiều độc lập ≥80 (shell90+audit85) | 100 | 100 | PASS |
| TC-RISK-06 | 2 detection CÙNG chiều (90+95) | 95 | 95 | PASS |
| TC-RISK-07 | 2 chiều độc lập, +10 chạm trần (95+85) | 100 | 100 | PASS |
| TC-RISK-08 | rule không map chiều → bỏ | 0 | 0 | PASS |
| TC-RISK-09 | score ≤ 0 → bỏ | 0 | 0 | PASS |
| TC-RISK-10 | 2 chiều độc lập, mạnh nhất=80 (setuid80+fw60) | 90 | 90 | PASS |
| TC-RISK-11 | CÙNG chiều defense_evasion (tamper80+fw60) | 80 | 80 | PASS |

**Kết quả: 11/11 PASS.**

### 6.3 FN_003 — Phân vùng tương đương cho bộ nhận dạng dòng lệnh

Hai vùng: **độc** (phải khớp đúng luật) và **lành** (không luật nào được khớp — tránh báo
nhầm). Mỗi vùng lấy các đại diện, trong đó vùng lành có cả các chuỗi "gần giống" để thử
đánh lừa.

| ID | Vùng | Đầu vào (argv) | Kỳ vọng | Thực tế | Status |
|---|---|---|---|---|---|
| TC-EP-01 | độc | bash reverse shell /dev/tcp | khớp BASH_SOCKET_SHELL_V1 | khớp | PASS |
| TC-EP-02 | độc | nc -e /bin/sh | khớp NETCAT_EXEC_SHELL_V1 | khớp | PASS |
| TC-EP-03 | độc | python socket shell | khớp PYTHON_SOCKET_SHELL_V1 | khớp | PASS |
| TC-EP-04 | độc | curl … \| sh | khớp DOWNLOAD_PIPE_SHELL_V1 | khớp | PASS |
| TC-EP-05 | độc | systemctl stop auditd | khớp SECURITY_TOOL_TAMPER_V1 | khớp | PASS |
| TC-EP-06 | lành | echo chuỗi chứa /dev/tcp (không redirect) | không khớp | không khớp | PASS |
| TC-EP-07 | lành | nc host port (không -e) | không khớp | không khớp | PASS |
| TC-EP-08 | lành | python in chuỗi (không dup2+shell) | không khớp | không khớp | PASS |
| TC-EP-09 | lành | curl -o file (không pipe shell) | không khớp | không khớp | PASS |
| TC-EP-10 | lành | systemctl restart nginx | không khớp | không khớp | PASS |
| TC-EP-11 | lành | git status | không khớp | không khớp | PASS |

**Kết quả: 11/11 PASS** (5 vùng độc khớp đúng, 6 vùng lành 0 báo nhầm).

### 6.4 FN_004–006 — Ca kiểm thử API (Postman/Newman, API live)

| ID | Mô tả | Steps | Kỳ vọng | Thực tế | Status |
|---|---|---|---|---|---|
| TC-API-01 | Health live | GET /health/live | 200, status=ok | HTTP 200, 2/2 assert | PASS |
| TC-API-02 | Health ready | GET /health/ready | 200, status=ready | HTTP 200, 2/2 assert | PASS |
| TC-API-03 | Đăng ký thiết bị | POST /devices/register | 201 + token | HTTP 201, 3/3 assert | PASS |
| TC-API-04 | Telemetry hợp lệ | POST /telemetry/events + token | 202 | HTTP 202, 1/1 assert | PASS |
| TC-API-05 | Token sai | POST + Bearer sai | 401 | HTTP 401 | PASS |
| TC-API-06 | Thiếu Authorization | POST không header | 401 | HTTP 401 | PASS |
| TC-API-07 | pid âm (-5) | POST data.pid=-5 | 422 | HTTP 422 | PASS |
| TC-API-08 | Lô 101 sự kiện (>100) | POST 101 events | 422 | HTTP 422 | PASS |

**Kết quả: 8 request / 12 assertion, 0 fail** (Newman, thời gian phản hồi TB 21ms).

---

## CHƯƠNG 7. THỰC THI VÀ BÁO CÁO

### 7.1 Thực thi kiểm thử

**7.1.1 Tự động (engine):** chạy `python docs/testing/gen_engine_testcases.py` sinh và
khẳng định 36 ca BVA/Decision/Equivalence trực tiếp trên engine → **36/36 PASS**. Bộ hồi
quy đầy đủ: `pytest` trên `apps/api` → **1.124 PASS, 79 SKIP** (79 ca cần PostgreSQL riêng
cho kiểm thử tích hợp); `cargo test` trên agent eBPF → **43 PASS, 1 ignored**; launcher →
**256 ca** thu thập.

**7.1.2 Tự động (API):** `newman run` collection trên API live → **8 request / 12
assertion, 0 fail**.

### 7.2 Báo cáo tổng hợp — **TEST REPORT**

| No. | Sheet / Nhóm | Chức năng | Total | Passed | Failed | Blocked | Not run | Automation | Manual | Progress |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | BVA-Severity | FN_001 | 14 | 14 | 0 | 0 | 0 | 14 | 0 | 100% |
| 2 | DecisionTable-Risk | FN_002 | 11 | 11 | 0 | 0 | 0 | 11 | 0 | 100% |
| 3 | Equivalence-Rules | FN_003 | 11 | 11 | 0 | 0 | 0 | 11 | 0 | 100% |
| 4 | Testcase API | FN_004–006 | 8 | 8 | 0 | 0 | 0 | 8 | 0 | 100% |
| | **TỔNG (thiết kế)** | | **44** | **44** | **0** | **0** | **0** | **44** | **0** | **100%** |

**Tỉ lệ Pass = 44/44 = 100%. Fail = 0.**

### 7.3 Độ bao phủ mã (hộp trắng)

Đo bằng pytest-cov trên `apps/api` (dữ liệu: `docs/testing/data/coverage.txt`):

| Module | Độ bao phủ |
|---|---|
| `detection/severity.py` | **100%** |
| `detection/behavior_risk.py` | **100%** |
| `detection/rules/command_line.py` | 91% |
| `operator/scan.py` | 82% |
| `operator/notify.py` | 76% |
| `operator/scan_watch.py` | 29% (mã fanotify cần root) |
| **TỔNG (`aegisx_api`)** | **84%** |

Hai module lõi được kiểm kỹ nhất (severity, behavior_risk) đạt **100%**. Phần thấp
(`scan_watch` 29%) là mã fanotify yêu cầu quyền root/kernel nên được kiểm bằng demo hệ
thống thủ công thay cho unit test, đã nêu rõ là hạn chế.

---

## KẾT LUẬN VÀ KIẾN NGHỊ

**Kết quả đạt được:** thiết kế và chạy thật 44 ca kiểm thử bằng 3 kỹ thuật hộp đen
(BVA, bảng quyết định, phân vùng tương đương) cho engine lõi và 8 ca API bằng Postman/Newman
— **100% PASS**; bộ hồi quy 1.124 test API + 43 test agent + 256 test launcher; độ bao phủ
tổng 84%, hai module quyết định an ninh đạt 100%. Mọi số liệu đều tái lập được từ script
và dữ liệu kèm theo.

**Hạn chế:** chưa kiểm thử web UI (hệ thống chưa có); mã fanotify/eBPF cần root nên bao
phủ unit test thấp, phải bù bằng demo thủ công; chưa đo tải (performance) API.

**Hướng phát triển:** bổ sung web UI + Selenium; thêm kiểm thử tải API (Newman/k6); mở
rộng ca biên cho các luật dòng lệnh còn lại; đưa toàn bộ suite vào CI gate.

---

## DANH MỤC TÀI LIỆU THAM KHẢO
1. ISTQB Foundation Level Syllabus — các mức, loại, kỹ thuật kiểm thử.
2. Pydantic & FastAPI documentation — ràng buộc dữ liệu và mã trạng thái HTTP.
3. Postman Learning Center — Collection, assertion, Newman.
4. Tài liệu nội bộ AegisX: `docs/blocking.md`, `docs/validation/`.

---

## PHỤ LỤC A. MÔ TẢ HỆ THỐNG & NHẬT KÝ LỖI

### A.1 Phạm vi chức năng kiểm thử (chi tiết đầu vào)

| FN | Đầu vào | Ràng buộc |
|---|---|---|
| FN_001 | score:int | 0..100, int thuần (từ chối bool/float) |
| FN_002 | danh sách detection (rule_id, score) | score>0, rule_id phải map 1 chiều |
| FN_003 | Event(argv, executable, event_type) | argv ≤ 256 phần tử, tổng ≤ 4096 ký tự |
| FN_004 | external_id, name, os, os_version, kernel, architecture | external_id khớp `^[A-Za-z0-9._:-]+$`, os="Linux" |
| FN_005 | events[] + Bearer token | ≤ 100 sự kiện/lô; token hợp lệ |
| FN_006 | (không) | — |

### A.2 Nhật ký lỗi (Defect log) — lấy từ lịch sử phát triển thực tế

| # | Khiếm khuyết (phát hiện) | Nguyên nhân | Cách sửa | Kiểm lại | Commit |
|---|---|---|---|---|---|
| D1 | Bắt exec ở userspace trễ ~275ms, chỉ bắt được 9% tiến trình ngắn | Đọc `/proc` sau khi tiến trình đã exec (đua) | Lấy argv **trong nhân** tại `sched_process_exec` | recall 100% (80/80) | c91f76d |
| D2 | argv đọc ra rỗng lúc chạy thật | Đọc `bprm->p` (đã cũ ở hook đó) | Đổi sang `mm->arg_start..arg_end` | argv đầy đủ | c91f76d |
| D3 | "bắt được 0,5%" — số liệu sai | Cửa sổ đo 10 phút lẫn sự kiện cũ | Đo lại trên cửa sổ sạch | 100% | 2d25371 |
| D4 | Lệnh `bash -c '…; sleep'` bị bash tối ưu exec-replace, mất token đánh dấu | Hiểu sai hành vi shell | Fixture kết thúc bằng builtin (`wait`) | Demo PASS | 93781b3 |
| D5 | Chặn (freeze) nhưng **im lặng**, không thông báo | Thiếu kênh cảnh báo cho hành động | Thêm `notify_action` (popup + log, không ngưỡng/ không dedup) | Test `test_notify_action_*` PASS | bb1e871 |
| D6 | Dịch vụ boot quét thư mục home bị chặn | SELinux chặn service hệ thống exec file `user_home_t` | Ghi nhận là hạn chế, tài liệu hoá | — | 44c1e4e |
| D7 | Rust test cứng 320/384 byte sau khi mở rộng ABI record | ABI đổi (thêm cmdline) | Cập nhật test 584/648 | cargo test PASS | 6d26e7a |

Mỗi lỗi đi theo chu trình: phát hiện → tìm nguyên nhân → sửa → **kiểm lại** → commit, đúng
quy trình xử lý khiếm khuyết trong kiểm thử.
