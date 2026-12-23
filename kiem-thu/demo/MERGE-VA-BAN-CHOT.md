# Merge CI và giữ bản kiểm thử đã chốt

Ngày 23/12/2026, người dùng yêu cầu kiểm tra và tiến hành merge PR #2. Trước merge: PR không phải draft, không xung đột, không có review yêu cầu sửa; đúng head `9efcffe5503374568f5c086dc4a1c569882e495e` đã PASS cả 9 job. Lệnh merge sử dụng expected head SHA để GitHub từ chối nếu head bị thay đổi.

[PR #2](https://github.com/nguyenloc110905-coder/AegisX/pull/2) đã merge vào GitHub `main`, tạo commit **`213693ff360b07d0dede14d573d1b7b54e5e7173`**. [CI trên main](https://github.com/nguyenloc110905-coder/AegisX/actions/runs/51156635359) được kích hoạt bởi push của chính merge commit này. Trạng thái tổng hợp ghi ở `CI-MERGED-MAIN-2026-12-23.json`.

## Phạm vi đã rà soát

PR thay đổi 10 file: cấu hình CI/release/Dependabot, pre-commit exclusion cho hồ sơ đóng băng, ba script/test automation và ba file test kế thừa. CI có quyền đọc mặc định, actions ghim SHA, PostgreSQL CI riêng; release có gate CI và chỉ kích hoạt khi đẩy tag phiên bản. Đợt này không tạo tag hay phát hành release.

Hai expected severity được sửa theo policy hiện hành: score 20 → low và score 5 → informational. Chỉnh sửa này khớp oracle trong candidate đã chốt. Test launcher resolve symlink của executable trước kiểm capability để kiểm đúng điều kiện trên Ubuntu. Các assertion nghiệp vụ vẫn được giữ.

Đối chiếu Git xác nhận **không thay đổi source sản phẩm API/agent/launcher/Rust**. Tuy nhiên, điều này không làm main trở thành candidate v2: patch duplicate accounting và fixture ORM của candidate vẫn có phạm vi/manifest riêng. CI main PASS không thay bằng chứng coverage >90%, Postman Desktop, E2E hoặc k6 học phần.

## Checkout đang dùng để demo

Thư mục dự án hiện tại giữ commit **`4115689e6ffc62d9ac532eb8b6815f8577716750`** để các script xác minh 495 file baseline tiếp tục khớp. `origin/main` đã fetch về merge commit mới. Các file helper/hướng dẫn demo đang viết dở được giữ nguyên.

Bản main mới đã được checkout riêng, detached HEAD, tại:

```text
kiem-thu/work/main-ci-213693f/
```

Thư mục này được Git ignore; có `.github/workflows/ci.yml` và nội dung đúng merge commit, không phải môi trường demo đã cài venv/DB. Có thể đối chiếu từ PowerShell:

```powershell
git -C kiem-thu/work/main-ci-213693f log -1 --oneline
git -C kiem-thu/work/main-ci-213693f status --short
```

Các lệnh `demo_course.py` trong [README](README.md) vẫn dùng candidate cũ đã xác minh và giữ nguyên seal. Không chạy `git pull` vào checkout demo trước khi chuẩn bị lại cách lưu baseline: ba file test và pre-commit config trong manifest cũ sẽ đổi, nên `workspace.py verify` sẽ báo mismatch đúng theo thiết kế.

Khi muốn chuyển hẳn bản nộp sang revision main mới, cần lập phạm vi/revision mới, giữ baseline cũ làm lịch sử và đo kiểm lại các phần bị ảnh hưởng; không sửa hash cũ để hợp thức hóa source mới. Việc merge CI hiện tại không tự thay thế mốc chốt kỹ thuật trước đó.
