# Rà soát PR #1: GitHub CI và phát hành theo tag

Ngày kiểm tra: 15/12/2026. PR: [ci: add verified GitHub CI and tag releases](https://github.com/nguyenloc110905-coder/AegisX/pull/1). Head được kiểm tra: `dfb74a7ba1288ff129a3081b51804dd05265cfb0`, nhánh `ci/github-actions-release`; base của PR là `spike/dropper-file-write-host` tại `2a38d209fbb77e6036e7bd064f6915cf8658bbcf`, **không phải main**.

## Kết luận

PR có CI và luồng đóng gói/phát hành GitHub Release theo tag. Các kiểm tra cục bộ được nêu bên dưới đã chạy; **chưa thể xác nhận toàn pipeline GitHub đạt** vì tài khoản bị chặn trước khi job khởi động. Không merge hoặc retarget PR, không tạo tag/release và không sửa source trên main trong đợt rà soát này.

## Nguyên nhân startup_failure

[Lượt pull_request 48784284460](https://github.com/nguyenloc110905-coder/AegisX/actions/runs/48784284460) có conclusion `startup_failure`, không có job/check run. Lượt push cùng head cũng startup_failure. Nhánh probe tối giản `ci/actions-smoke-probe` trước đó có cùng hiện tượng. API không cung cấp log thực thi test vì job chưa chạy.

Người dùng đã mở trang Actions bằng trình duyệt đăng nhập và cung cấp nguyên văn thông báo:

> The job was not started because recent account payments have failed or your spending limit needs to be increased. Please check the 'Billing & plans' section in your settings

Nguồn của thông báo là nội dung người dùng chép từ giao diện, được lưu riêng và ghi rõ nguồn; không giả là log được API tải về. Kết luận: cần chủ tài khoản/repo kiểm tra trạng thái Billing & plans; sửa YAML không giải quyết được chặn tài khoản này. Chưa kết luận sau khi gỡ chặn thì tất cả job sẽ PASS.

Đã thử API chạy lại **riêng lượt CI của PR**: GitHub trả HTTP 403, `This workflow run cannot be retried`. API đọc Actions permissions cũng trả 403. Không thay đổi billing, spending limit, quyền Actions hoặc thiết lập repo. Không coi các phản hồi HTTP này là lỗi assertion của test.

## Phạm vi workflow hiện có

| Phần | Nội dung |
|---|---|
| Foundation | Kiểm tra cấu trúc repo, whitespace, Compose và pre-commit |
| Python static | Ruff và mypy cho API/agent/launcher |
| Python tests | Agent và launcher |
| API tests | PostgreSQL 17 riêng, migration guard, API unit/integration |
| Rust | Cài build tools, fmt, Clippy, test và release build |
| Release | Tag gọi CI, kiểm tra version, build ba wheel và helper archive, checksum rồi publish GitHub Release |

Điểm tích cực: action ngoài được ghim full SHA, checkout không lưu credential, quyền mặc định chỉ đọc, không dùng pull_request_target; migration chỉ nhận URL test được truyền rõ ràng và tên database kết thúc `_test`. Release không phải tự triển khai ứng dụng lên server/endpoint.

## Các điểm cần hoàn thiện

1. **Chặn ngoài code:** chủ tài khoản xử lý trạng thái Billing & plans rồi tạo lượt CI mới hoặc dùng cơ chế chạy lại khi GitHub cho phép. Không đánh dấu required checks đạt dựa trên kiểm tra cục bộ.
2. **Test automation chưa được đưa vào CI:** có `scripts/tests/test_github_automation.py` với chín test, nhưng workflow gốc chỉ gọi các thư mục test ứng dụng. Vì vậy hợp đồng release/version/migration guard chưa được job pytest hiện tại tự thực thi.
3. **Thiếu bằng chứng JUnit của CI:** job pytest gốc chưa truyền `--junitxml` hoặc upload test artifact khi FAIL. Release workflow có artifact đóng gói, khác với bằng chứng kiểm thử.
4. **Cần xác định nhánh tích hợp:** PR hiện đi vào nhánh spike. So với main nó còn kéo theo thay đổi sản phẩm và test ngoài CI; không nên đổi base/merge chỉ để bật Actions mà chưa rà phạm vi.
5. **Tích hợp hồ sơ kiểm thử trên main cần riêng một lượt rà:** 19 case trong kiem-thu chưa nằm trong PR và runner hiện gắn đường dẫn WSL cục bộ, không thể đưa nguyên lệnh đó vào GitHub runner. Ngoài ra pre-commit --all-files có hook sửa trailing whitespace/end-of-file; khi tích hợp với hồ sơ bằng chứng thô cần tránh hook tự sửa log/JUnit và làm lệch hash. Chưa thay policy hook của repo trong bản vá này.

## Bản vá CI đề xuất

[28-DE-XUAT-CI.patch](28-DE-XUAT-CI.patch) chỉ thay `.github/workflows/ci.yml` trên head PR đã kiểm tra:

- Thêm nhánh matrix `automation`, dùng project launcher để chạy chín test trong scripts/tests/test_github_automation.py.
- Xuất JUnit cho agent/launcher/automation và API PostgreSQL vào thư mục tạm runner.
- Upload JUnit với `if: always()` và action ghim SHA, giữ 14 ngày. Nếu setup thất bại trước pytest thì artifact có thể chưa tồn tại; workflow cảnh báo, không coi đó là test PASS.

Bản vá đã áp dụng **trong worktree tách biệt** `kiem-thu/work/ci-pr-1`, chưa commit hoặc push lên nhánh PR. Nó bổ sung khả năng kiểm tra/lưu bằng chứng; không sửa được chặn billing. Có thể xem nội dung trước khi quyết định cập nhật PR. Không chạy `git apply` trên main vì workflow CI hiện chưa có ở main.

## Kiểm tra cục bộ và bằng chứng

Bằng chứng nằm trong [thư mục rà soát](bang-chung/RUN-CI-REVIEW-20261215T104524.730316Z/), gồm original workflow, workflow đề xuất, patch, JUnit, log static checks, metadata và phản hồi API. Kết quả cụ thể nằm trong `review-summary.json` và `static-results.json` của thư mục đó.

- Chín test hợp đồng automation trên workflow gốc: **9 PASS**. Một cảnh báo pytest không tạo được cache ở /dev do cấu hình kiểm tra tạm; không phải failure. Sau bản vá chạy lại với cache provider tắt: **9 PASS**, không thay source test hoặc expected.
- Actionlint **v1.7.12**, archive được đối chiếu checksum từ release chính thức: workflow gốc và đề xuất đều exit 0. Chỉ kiểm tra YAML/schema/context; ShellCheck và Pyflakes bị tắt trong lệnh này, không ghi là đã kiểm tra toàn bộ shell/Python inline.
- Script xác minh tag/package version trên PR, đầu vào v0.1.0: exit 0. Chỉ chạy script kiểm tra, không tạo hoặc đẩy tag.
- Ruff/mypy thực thi trên source/test của worktree PR, dùng công cụ từ venv snapshot baseline đã có và cache riêng. Đây không phải một môi trường CI sạch mới được sync dependency theo PR; đọc từng exit code trong bảng kết quả kèm bằng chứng.

| Kiểm tra static trên PR | Ruff | Mypy |
|---|---|---|
| API | PASS, exit 0 | PASS, exit 0 |
| Agent | PASS, exit 0 | PASS, exit 0 |
| Launcher | PASS, exit 0 | PASS, exit 0 |

Bản patch cũng qua `git apply --cached --check` đối với index head PR nguyên gốc; lệnh chỉ kiểm tra khả năng áp dụng, không stage hoặc cập nhật PR. Chín automation test kiểm tra script và các invariant nội dung workflow; chúng không thay thế việc chạy toàn bộ job trên GitHub.

Chưa chạy lại toàn bộ pytest PostgreSQL, Rust build/native, Compose/pre-commit hoặc đóng gói/phát hành release trong đợt này. Những số PASS/build được ghi trong mô tả PR là kết quả tác giả công bố, không tự gán thành bằng chứng của đợt rà soát này. Kết quả kiểm thử main trong các tài liệu trước vẫn được giữ nguyên.

PR còn sửa expected của hai integration case severity (low/20 và informational/5). Chưa áp dụng các thay đổi đó lên main; các finding QA-004/005 của baseline không được tự đóng chỉ vì xem thấy diff trên PR.

## Điều kiện kết luận CI hoạt động

Sau khi gỡ chặn tài khoản, cần lượt mới trên đúng head/merge commit có các job thực sự chạy, exit code và trạng thái PASS/FAIL/SKIP rõ ràng; với bản vá thì kiểm tra thêm artifact JUnit tải được cả khi có FAIL. Tiếp đó mới đánh giá required checks/branch protection. Tag-release cần kiểm tra riêng cơ chế version, asset và checksum trước khi coi luồng phát hành đã được xác minh trên GitHub.

## Kiểm tra lại sau khi người dùng báo đã xử lý billing

Đã push commit rỗng `d9643355effd53948d921839d8002f0ea4527b7a` lên chính nhánh PR để tạo sự kiện mới; tree bằng parent `dfb74a7`, không đổi main hoặc nội dung code. Không áp dụng bản vá 28 trong commit này.

[Lượt PR mới 49586592251](https://github.com/nguyenloc110905-coder/AegisX/actions/runs/49586592251) và lượt push 49586576772 đều failure. Có tám job được định nghĩa, nhưng không job nào có runner hoặc step thực thi, không có test case nào chạy. Cả tám check-run annotations của lượt PR mới đều trả: “The job was not started because your account is locked due to a billing issue.” Đây là phản hồi API trực tiếp của lượt mới, không suy ra từ lỗi cũ.

[Bằng chứng kiểm tra lại](bang-chung/RUN-CI-RECHECK-20261215T161601.717010Z/summary.json) kèm metadata, annotations và commit trigger. Việc người dùng đã xử lý billing không đồng nghĩa GitHub đã gỡ khóa Actions; cần đối chiếu trạng thái tài khoản chủ repo và nếu còn khóa thì liên hệ GitHub Support. Chưa có bằng chứng kết luận nguyên nhân khóa chi tiết hơn thông báo GitHub.
