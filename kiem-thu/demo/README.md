# Lệnh chạy thử trực tiếp cho giảng viên

**Demo CI bằng PR thật:** xem [CI-DO-XANH-ON-DINH.md](CI-DO-XANH-ON-DINH.md): tạo PR → Ruff đỏ → xóa file lỗi trên cùng nhánh → 9 job xanh.

**Muốn thao tác bằng chuột:** mở [HUONG-DAN-BAM-NUT.md](HUONG-DAN-BAM-NUT.md). VS Code của thư mục dự án hiện tại đã có các mục `AX ...` trong **Terminal → Run Task…**; bản mẫu cấu hình ở [vscode-tasks.json](vscode-tasks.json).

Ngày **23/12/2026**, đã kiểm tra và merge [PR #2](https://github.com/nguyenloc110905-coder/AegisX/pull/2) vào GitHub `main`, commit `213693ff360b07d0dede14d573d1b7b54e5e7173`. CI của PR trước merge PASS 9/9 job; [CI push trên main](https://github.com/nguyenloc110905-coder/AegisX/actions/runs/51156635359) cũng đã hoàn tất **PASS 9/9 job** tại chính merge commit. Kết quả ở [JSON sau merge](CI-MERGED-MAIN-2026-12-23.json); trạng thái trước merge giữ ở [JSON lịch sử](CI-2026-12-23.json). Ảnh hưởng tới baseline và cách giữ bản demo ở [MERGE-VA-BAN-CHOT.md](MERGE-VA-BAN-CHOT.md).

CI gồm policy, Ruff/Mypy, pytest agent/launcher/automation, API với PostgreSQL và Rust format/clippy/test/build. CI đó **không đo coverage học phần >90%, không chạy Postman Desktop/CLI-E2E/k6 học phần**. Các phần đó có bằng chứng riêng ở hồ sơ đã chốt. Bản CI trên main và candidate học phần được nhận diện riêng; không thay candidate chỉ để demo.

Các lệnh dưới đây chạy **candidate v2 đã chốt trên máy hiện tại**, không chạy code PR. Chúng dùng lại WSL/venv đã chuẩn bị, ghi kết quả mới vào vùng ignored `kiem-thu/work/demo/`, không cập nhật Excel, manifest chốt hoặc `mon-hoc/latest-*.json`. Riêng E2E lưu thêm bằng chứng gốc ở `kiem-thu/results/RUN-E2E-*` và journal trong home Linux.

## Chuẩn bị mỗi buổi

Mở **PowerShell** trong thư mục dự án. Dùng cùng một terminal cho các lệnh ngắn; riêng API server giữ một terminal khác chạy liên tục.

```powershell
Set-Location 'D:\IT\ITCLASS\KTPM\BTL\AegisX'
```

Mở Docker Desktop, đợi engine sẵn sàng. Chỉ khởi động container PostgreSQL test đã có:

```powershell
docker start aegisx-qa-pg17-20261214
python -B kiem-thu/scripts/demo_course.py check
```

`check` phải báo candidate/gate PASS và kiểm được kết nối PostgreSQL. Nếu Docker báo không kết nối engine, đợi Docker Desktop mở xong rồi chạy lại. Nếu máy mới chưa có WSL/snapshot/venv/URL DB/công cụ, làm setup theo [runbook](../mon-hoc/CHAY-LAI-DOT-HOAN-THIEN.md); các lệnh này không phải bộ cài một máy mới. Script không in URL/password DB.

## 1. Unit

```powershell
python -B kiem-thu/scripts/demo_course.py unit
```

Kỳ vọng API **599 PASS**, agent **51 PASS**, launcher **7 PASS**: tổng **657 PASS**. Mỗi package có console log/JUnit riêng. Đây là tập con của regression, không cộng lặp vào tổng test duy nhất.

## 2. Integration và hồi quy đầy đủ

**Trong buổi trình bày ngắn**, chạy hai case đại diện với PostgreSQL thật: đăng ký/ingestion/persistence và execution/idempotency/console evidence. DB được tạo rỗng và migration riêng cho lần demo.

```powershell
python -B kiem-thu/scripts/demo_course.py integration-quick
```

Kỳ vọng **2 PASS**. Đây là hai case chọn để demo, không phải toàn bộ Integration hoặc phép đo coverage mới.

**Trước buổi báo cáo**, khi cần kiểm lại đầy đủ, chạy:

```powershell
python -B kiem-thu/scripts/demo_course.py integration
```

Tạo DB test rỗng mới, migration rồi chạy toàn bộ suite API/agent/launcher. Đây là **full regression có Integration**, không gọi tất cả case là Integration. Dự kiến mất khoảng 10 phút hoặc lâu hơn tùy máy; chuẩn bị trước buổi báo cáo nếu thời gian trình bày ngắn.

Kỳ vọng API **1.147 PASS/1 SKIP**, agent **447 PASS/5 SKIP**, launcher **254 PASS/2 SKIP**. Tổng **1.848 PASS/8 SKIP**; đọc lý do SKIP trong log, không tính SKIP là PASS. Thất bại ở package nào thì dừng ở package đó.

Bộ bổ sung/độc lập khi cần kiểm lại đủ phạm vi:

```powershell
python -B kiem-thu/scripts/demo_course.py extra
```

Kỳ vọng **336 PASS**. Tổng duy nhất full + extra là **2.184 PASS/8 SKIP**; số lần chạy mới không làm tăng số case duy nhất.

## 3. Trình bày coverage trước API

```powershell
python -B kiem-thu/scripts/demo_course.py coverage
```

| Package | Statement | Coverage.py tổng hợp | Branch riêng |
|---|---:|---:|---:|
| API | 92,45% | 90,46% | 84,62% |
| Agent | 92,43% | 90,18% | 81,72% |
| Launcher | 91,21% | 90,07% | 86,73% |

Đây là **đọc và kiểm hash bằng chứng đo trước API đã chốt**, không phải đo coverage lại từ lượt demo vừa chạy. Mỗi package statement và tổng hợp đều >90%; branch riêng chưa >90%. Nếu cần tạo phép đo/cổng mới, dùng quy trình acceptance trong runbook và chạy lại Desktop/các tầng sau theo cổng mới.

Mở HTML để chỉ dòng/nhánh chưa phủ khi thầy hỏi:

```powershell
Start-Process 'kiem-thu/ho-so/bang-chung/RUN-COURSE-COVERAGE-20261216T185259.739106Z/api-coverage/index.html'
```

## 4. API bằng Postman Desktop

Trong **terminal A**, chạy:

```powershell
python -B kiem-thu/scripts/demo_course.py server
```

Đợi `READY: http://127.0.0.1:8765`, giữ terminal mở. Server dùng DB demo mới; từ chối nếu cổng 8765 đang được dùng. Không tắt tiến trình khác để giành cổng. Kết thúc bằng Ctrl+C, helper chỉ dừng server con do nó tạo.

Trong **Postman Desktop**:

1. Import `kiem-thu/mon-hoc/api/AegisX.postman_collection.json` và `kiem-thu/mon-hoc/api/local.postman_environment.json` nếu chưa có.
2. Chọn collection **AegisX course API - NOT RUN until recorded**. Đây là tên trong file gốc, không phải trạng thái kết quả hiện tại. Chọn environment **AegisX local synthetic test**; `baseUrl=http://127.0.0.1:8765`.
3. Chọn **Run → Functional/Local → 1 iteration**, giữ thứ tự request 01–10. Tắt Keep variable values, lưu cookies và responses; không export token runtime.
4. Start run. Kỳ vọng **19 assertions PASS, 0 Failed, 0 Errors**. Case token sai trả 401 và batch 101 trả 422 là expected PASS.
5. Chụp ảnh kết quả của lần chạy mới, lưu riêng vào `work/demo/`; không lấy ảnh lịch sử để khai lần mới PASS. Helper không tự xác nhận hay ghi nhận một lượt Desktop mới.

Newman bổ sung, chạy trong **terminal B** sau khi đã demo Desktop:

```powershell
python -B kiem-thu/scripts/demo_course.py api
```

Kỳ vọng **10 request/19 assertion PASS**. Newman không thay yêu cầu thực thi Desktop. Tài liệu thao tác và giới hạn export run-results của tài khoản ở [POSTMAN-DESKTOP.md](../mon-hoc/POSTMAN-DESKTOP.md).

## 5. CLI/E2E đã được thầy duyệt thay UI

Trong terminal B, giữ server terminal A chạy:

```powershell
python -B kiem-thu/scripts/demo_course.py e2e
```

E2E tự dùng DB/cổng riêng, chạy online → API riêng ngừng → journal giữ event → API phục hồi → kiểm ACK/UUID/PostgreSQL/checksum. Nó không dừng server cổng 8765. Kỳ vọng `status: PASS`; số event có thể khác theo hoạt động máy, oracle là bảo toàn event chứ không phải cố định 44/45 event.

## 6. Performance

Không chạy pytest/coverage cùng lúc bài tải. Sau E2E PASS, terminal A vẫn READY, terminal B chạy lần lượt:

```powershell
python -B kiem-thu/scripts/demo_course.py smoke
```

Chỉ khi smoke PASS mới chạy:

```powershell
python -B kiem-thu/scripts/demo_course.py load
```

Smoke 1 VU/10s; load 5 VU/30s. Ngưỡng nhóm đã đề xuất: p95<500ms, HTTP error<1%, business error<1%. Lệnh load kiểm smoke PASS trên **cùng phiên server demo**. Raw metrics JSON, summary JSON và report HTML ở thư mục run vừa in ra. Số ms/request/s thay đổi theo máy; lấy số của run mới, không chép số cũ. Đây không phải stress/soak hay chứng minh công suất tối đa.

## Kết thúc và xem bằng chứng

Ctrl+C terminal A. Đọc đường dẫn `Evidence:` ở cuối mỗi lệnh, hoặc mở:

```powershell
explorer.exe 'kiem-thu\work\demo'
```

Các lượt demo được tách khỏi bộ acceptance đã chốt. Đọc kết quả thật trước khi trình bày; khi có FAIL, giữ log và giải thích, không sửa expected/timeout/exclusions để đổi thành PASS. PDF, slide và demo plan trình bày trước đây không bị sửa bởi helper này.
