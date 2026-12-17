# Coverage: bằng chứng thiếu và cách triển khai tiếp

**Kết quả mới 16/12/2026:** xem [báo cáo](BAO-CAO-KIEM-THU.md) và `latest-coverage.json`. Coverage.py tổng hợp hiện đạt API 90,06%, agent 90,18%, launcher 90,07%; dòng lần lượt 91,81%/92,43%/91,21%; nhánh 84,91%/81,72%/86,73%. Không tuyên bố nhánh đã >90%. Các bảng dưới đây là gap **baseline trước đợt bổ sung**, dùng làm lịch sử thiết kế, không phải số missing của run cuối.

Phân tích trực tiếp JSON coverage đã lưu, không đo mới. API lấy `RUN-PG-20261214T152624.151811Z`; agent/launcher lấy `RUN-BASELINE-20261214T151812.103566Z`. Source JSON ở `kiem-thu/ho-so/bang-chung/<Run ID>/<suite>-coverage.json`.

## Khoảng cách tới >90%

| Thành phần | Dòng đạt/tổng | Cần thêm ít nhất để >90% dòng | Nhánh đạt/tổng | Cần thêm ít nhất để >90% nhánh |
|---|---:|---:|---:|---:|
| API | 3.664/4.105 | 31 | 1.127/1.400 | 134 |
| Agent | 2.896/3.274 | 51 | 665/870 | 119 |
| Launcher | 1.388/1.820 | 251 | 428/618 | 129 |

Công thức: `floor(0,9 × tổng) + 1 − số đã phủ`, giữ nguyên mẫu số và phạm vi. Đây là số **statement/branch bổ sung**, không phải số test cần viết. Nếu thay source, tổng có thể đổi và phải đo lại. Muốn đạt cả hai cần tính riêng; `percent_covered` hỗn hợp của coverage.py không thay hai tỷ lệ này.

## Vùng thiếu ưu tiên đọc trước khi thiết kế case

| Mã nguồn | Dòng thiếu | Nhánh thiếu | Ví dụ cạnh CFG chưa thực thi trong run lịch sử |
|---|---:|---:|---|
| API `detection/rules/command_line.py` | 64 | 67 | 100→105; 171→172; 173→174; 173→175 |
| API `operator/scan.py` | 64 | 46 | 75→76; 83→84; 107→113 |
| API `operator/live.py` | 67 | 35 | 50→55; 145→146; 276→277 |
| Agent `local_store.py` | 95 | 47 | 91→92; 122→123; 124→125 |
| Agent `realtime/source.py` | 51 | 25 | 43→45; 53→54; 53→55 |
| Agent `realtime/coordinator.py` | 28 | 32 | 81→82; 146→147; 148→149 |
| Launcher `installer.py` | 205 | 102 | 95→96; 98→99; 104→110 |
| Launcher `runtime.py` | 54 | 27 | 94→96; 99→102; 103→104 |
| Launcher `realtime.py` | 38 | 17 | 39→40; 45→46; 53→54 |

Số dòng trên theo commit đóng băng; không suy diễn nghiệp vụ của cạnh CFG chỉ từ số dòng. Mở hàm và fixture thực tế rồi chọn input kích hoạt nhánh với expected độc lập. CLI có subprocess chưa instrument: cần xem coverage của tiến trình con, không tự kết luận thiếu kiểm thử chỉ từ báo cáo tiến trình cha.

## Đợt bổ sung nên làm gì?

1. Thống nhất severity cho QA-004/005 và đơn vị duplicate của QA-007. Với timeout OBS-006, thu durations/tài nguyên và lặp lại có kiểm soát trước khi chỉnh ngưỡng. Không sửa assertion chỉ để xanh.
2. Chọn nhánh rủi ro dữ liệu trước: rollback/quarantine/backlog/corruption của journal; command-line input gần biên và negative; lỗi dependency của CLI/installer. Ghi case ID, requirement, input, expected, CFG edge và lý do lựa chọn trong Excel **trước** khi viết test.
3. Viết test học phần ở thư mục riêng trong `kiem-thu/`, chạy trên snapshot phù hợp. Không chạy cài service thật chỉ để phủ nhánh installer; dùng dependency giả ở Unit và giữ test native ở môi trường đủ điều kiện. Test với mock không chứng minh service/native thực sự hoạt động.
4. Đo lại toàn suite và test bổ sung cùng commit, cùng cấu hình `--source` và branch. Nếu tách tiến trình dùng `coverage combine` đúng dataset/relative paths; không cộng phần trăm giữa run. Giữ bản coverage cũ và mới để so sánh.
5. Chỉ công bố đạt khi JSON cho thấy >90% trong phạm vi đã thống nhất, test bắt buộc PASS, oracle được chốt. Nếu thầy duyệt phạm vi module hẹp thì ghi đúng phạm vi trên bìa/báo cáo, không chuyển thành tuyên bố chất lượng toàn AegisX.

Bản phân tích gap ban đầu chưa thực hiện sửa bug/tăng coverage. Đợt tiếp theo đã thực thi trên candidate có patch và manifest riêng; xem báo cáo mới, không thay nhãn hoặc phần trăm của baseline cũ.
