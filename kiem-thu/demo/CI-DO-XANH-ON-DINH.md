# Demo bằng PR thật: thêm lỗi → CI đỏ → sửa → CI xanh

Dùng workflow **CI của dự án**, gồm 9 job. Mẫu Classroom trước đây chỉ minh họa một kiểm tra lint, không thay thế quy trình PR này.

## 1. Tạo PR khi trình bày

Mở [trang tạo PR từ nhánh đã chuẩn bị](https://github.com/nguyenloc110905-coder/AegisX/compare/main...demo/ci-pr-ready?expand=1).

1. Đăng nhập tài khoản GitHub có quyền trên repository.
2. Kiểm tra **base: main**, **compare: demo/ci-pr-ready**.
3. Đặt tiêu đề `Demo CI: phát hiện import thừa rồi sửa trên cùng PR`.
4. Bấm **Create pull request**, rồi mở tab **Checks**. CI tự chạy.
5. Đợi đủ 9 job: **Python static checks (api)** phải đỏ ở bước **Ruff**, báo **F401: os imported but unused** tại `apps/api/src/aegisx_api/ci_demo_failure.py`. Tám job khác cần xanh.

Nếu job khác lỗi, đọc log: đó không phải lỗi chủ đích của demo. Nhánh có bản sửa đồng bộ test phục hồi agent và file import thừa; không thay workflow, tắt test hoặc tăng timeout.

## 2. Sửa trên cùng PR

1. Mở [file gây lỗi trên nhánh demo](https://github.com/nguyenloc110905-coder/AegisX/blob/demo/ci-pr-ready/apps/api/src/aegisx_api/ci_demo_failure.py).
2. Mở menu thao tác của file → **Delete file**. File này chỉ chứa `import os` để minh họa lỗi.
3. Bấm **Commit changes**, ghi `fix: remove intentional unused import`.
4. Chọn commit **trực tiếp vào demo/ci-pr-ready**. Không tạo nhánh hay PR thứ hai.
5. Quay lại **PR vừa tạo → Checks**. CI tự chạy cho commit mới.
6. Đợi **9/9 job xanh**. Mở Ruff xem `All checks passed!`, rồi mở pytest agent/API xem kết quả test.

**Re-run không thay thế việc sửa code:** chạy lại cùng commit có lỗi vẫn phải báo F401. Commit sửa lỗi mới tạo lượt xanh trên cùng PR.

## 3. Kết thúc và dùng lại

Bấm **Close pull request** sau khi trình bày. Không cần merge PR demo.

Lần đầu, nhánh đã có file lỗi. Nếu đã xóa file ở lần trước, muốn tạo PR mới thì:

1. Đóng PR demo cũ nếu còn mở.
2. Mở [thư mục aegisx_api trên nhánh demo](https://github.com/nguyenloc110905-coder/AegisX/tree/demo/ci-pr-ready/apps/api/src/aegisx_api).
3. **Add file → Create new file**, tên `ci_demo_failure.py`.
4. Nhập một dòng `import os`, kết thúc bằng xuống dòng; commit trực tiếp vào **demo/ci-pr-ready**.
5. Làm lại mục 1 để tạo PR mới.

Nếu giữ PR cũ mở, các commit thêm/xóa file sẽ tự chạy CI trên PR đó.

## 4. Nói với giảng viên

> Nhóm tạo nhánh và mở PR vào main. CI tự kiểm tra thay đổi, phát hiện import không sử dụng bằng Ruff nên báo đỏ. Nhóm sửa trên cùng nhánh; PR tự cập nhật và CI kiểm tra commit mới. Khi đủ chín job đạt, PR chuyển xanh. Lỗi này được cài chủ đích để minh họa quy trình.

CI xanh không tự chứng minh main đã bật chặn merge khi CI đỏ: đó là cấu hình bảo vệ nhánh riêng. CI này cũng không thay minh chứng coverage, Postman Desktop, CLI/E2E và k6 của học phần.

## 5. Kiểm chứng và giới hạn

Test agent cũ nhận tín hiệu ACK rồi đọc trạng thái liên tục bằng `sleep(0)`, trong khi coordinator còn phải ghi SQLite để đóng các khoảng gián đoạn. Bản sửa chờ bằng Event sau khi thao tác đóng khoảng gián đoạn thực sự hoàn tất. Coordinator gán healthy ngay sau đó, không có await xen giữa. Test vẫn kiểm tra healthy, ACK, restart, provenance mới và dữ liệu sau khi mở lại journal.

Kiểm tra cục bộ: **447 PASS, 5 SKIP** toàn bộ agent; **90/90** tình huống phục hồi lặp lại với Python thread-switch interval 0,25 giây; Ruff và định dạng đạt. Bản cũ chưa tái hiện timeout cục bộ, nên chưa khẳng định đã chứng minh toàn bộ nguyên nhân lỗi runner trước đây.

Đã kiểm chứng trên cùng [PR số 6](https://github.com/nguyenloc110905-coder/AegisX/pull/6): [lượt đỏ](https://github.com/nguyenloc110905-coder/AegisX/actions/runs/51170379642) có 8 job PASS, 1 job FAIL đúng F401; [lượt xanh sau khi xóa file](https://github.com/nguyenloc110905-coder/AegisX/actions/runs/51170964382) có đủ **9/9 job PASS**. PR kiểm chứng đã đóng, chưa merge. Nhánh **demo/ci-pr-ready** có sẵn file lỗi để bạn tự tạo PR mới khi trình bày.

Chi tiết ở [CI-PR-VERIFICATION.json](CI-PR-VERIFICATION.json); bản vá test ở [agent-recovery-sync.patch](agent-recovery-sync.patch). Đã kiểm lại 107 file học phần và 1.266 file hồ sơ: không có sai khác.

Thực hành trước buổi báo cáo. GitHub runner và mạng vẫn có thể gặp sự cố; chỉ F401 tại file mẫu là màu đỏ mong đợi. Bản sửa test nằm trên nhánh demo; main chưa nhận thay đổi này nếu chưa merge PR sửa test. Hồ sơ kiểm thử đã chốt giữ nguyên.

Tham khảo thao tác GitHub: [tạo PR](https://docs.github.com/en/pull-requests/how-tos/create-pull-requests/creating-a-pull-request), [xóa file và commit lên nhánh](https://docs.github.com/en/repositories/working-with-files/managing-files/deleting-files-in-a-repository).
