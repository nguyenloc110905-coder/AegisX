# Nhật ký chuẩn bị môi trường — 14/12/2026

## Đã xác minh

- Windows 11 Pro, build 26300.
- WSL 3.0.5.0; kernel của gói WSL 6.18.58.1-1.
- WSL default version: 2.
- Ban đầu `wsl --list --verbose` chỉ có `docker-desktop`, Stopped, version 2.
- `wsl --list --online` có Ubuntu-24.04.
- Commit gốc: `fc2c43f98ed027cc354e995fa9657bedc85e0652`.
- Git không có thay đổi tệp được quản lý lúc bắt đầu.
- Đã tạo baseline SHA-256 cho 495 tệp gốc và inventory 341 tệp liên quan/hỗ trợ.
- Đã chạy `workspace.py verify`: 495 tệp khớp baseline.
- Đã chạy `workspace.py prepare --destination kiem-thu/work/verification-copy`: sao chép thành công và kiểm tra 495 tệp bản sao khớp baseline. Bản này dùng kiểm tra công cụ chuẩn bị, không phải môi trường Ubuntu hoàn chỉnh.
- Phát hiện shell script ở checkout Windows có CRLF. Đã bổ sung SHA-256 nội dung Git chuẩn và đổi prepare sang `git archive` đúng commit, không chuyển đổi mã gốc. Đã chạy lại prepare tại `kiem-thu/work/linux-snapshot`: đủ 495 tệp khớp SHA-256 của Git, shell script giữ LF và quyền executable của Git. Dùng bản này thay cho `verification-copy` khi kiểm tra công cụ.
- Đã kiểm tra cú pháp script và đọc UTF-8 tài liệu thành công.
- `git diff --exit-code` và `git diff --check` không báo thay đổi/lỗi trên tệp gốc. Git chỉ thấy thư mục mới `kiem-thu/`.

## Cài Ubuntu

- Đã thử `wsl --install -d Ubuntu-24.04 --no-launch`; phiên qua pipe chờ không có đầu ra. Đã dừng đúng các tiến trình cài của phiên này trước khi thử lại.
- Đã chạy `wsl --install -d Ubuntu-24.04 --web-download --no-launch` trong terminal tương tác; đã có thông báo `Downloading: Ubuntu 24.04 LTS` và phần trăm tăng.
- Trình cài đã hoàn tất với exit code 0 và thông báo `Distribution successfully installed. It can be launched via 'wsl.exe -d Ubuntu-24.04'`.
- Ubuntu-24.04 được đăng ký với WSL version 2. Giữ nguyên distribution mặc định `docker-desktop`.
- Chưa chạy khởi tạo tài khoản lần đầu. Người dùng mở `wsl -d Ubuntu-24.04` để tự tạo username/password Linux; chưa xác minh shell và cài công cụ bên trong Ubuntu.

## Chưa thực hiện

- Chưa cài công cụ Python/uv bên trong Ubuntu.
- Chưa cài/bật dịch vụ AegisX, chưa bật helper hay cấp capability.
- Chưa khởi động PostgreSQL/Docker cho test, chưa cấu hình database tích hợp.
- Chưa chạy pytest, lab detection, test native hoặc đo coverage trong đợt chuẩn bị này.
