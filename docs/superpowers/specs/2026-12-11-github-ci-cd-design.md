# Thiết kế CI CD GitHub cho AegisX

## Mục đích

Thiết lập GitHub Actions để mọi thay đổi được kiểm tra bằng đúng công cụ của repository và chỉ tạo GitHub Release khi người duy trì chủ động đẩy tag phiên bản. Pipeline không tự triển khai lên máy chủ vì repository chưa có Dockerfile, registry contract hoặc môi trường đích.

## Phạm vi

- CI chạy khi push nhánh, pull request, gọi thủ công hoặc được workflow release gọi lại.
- Kiểm tra cấu trúc repository, YAML TOML, whitespace và cấu hình Compose.
- Ruff, mypy và pytest cho API, agent và launcher.
- API integration dùng PostgreSQL 17 riêng qua `AEGISX_TEST_POSTGRES_URL`; không đặt `DATABASE_URL` trong job test.
- Rust chạy fmt, clippy, test và release build với clang, bpftool và libelf.
- CD chạy khi push tag `vX.Y.Z`, bắt buộc CI đạt, kiểm tra tag khớp bốn phiên bản package, build ba wheel Python và binary Rust, tạo SHA256SUMS rồi phát hành GitHub Release.
- Native eBPF fanotify signal test cần quyền host không được giả lập là đã chạy trên runner thường; các test tự skip hoặc ignored phải hiển thị đúng trạng thái.

## Các hướng đã cân nhắc

1. CI và GitHub Release theo tag. Được chọn vì phù hợp code hiện tại và không cần hạ tầng ngoài.
2. CI và GHCR. Chưa chọn vì repository không có Dockerfile cho API agent và helper.
3. Deploy thẳng lên server. Loại khỏi phạm vi vì chưa có máy chủ, secret, rollback và health contract.

## Kiến trúc workflow

- `.github/workflows/ci.yml` là workflow tái sử dụng, chỉ có `contents: read`, hủy lượt cũ cùng ref và chia job theo ranh giới lỗi.
- `.github/workflows/release.yml` chỉ nhận tag SemVer, gọi `ci.yml`, sau đó build và publish. Job build chỉ đọc; job publish mới được ghi release.
- `.github/dependabot.yml` cập nhật GitHub Actions định kỳ để các SHA ghim không bị cũ vô hạn.
- `scripts/verify_release_version.py` là cổng xác nhận tag và version metadata.
- `scripts/tests/test_github_automation.py` khóa các invariant bảo mật và nội dung workflow.

## Ràng buộc an toàn

- Không dùng `pull_request_target`, không chạy mã PR với token ghi và không truyền secrets cho pull request.
- Action ngoài repository phải ghim full SHA và có chú thích phiên bản.
- Checkout đặt `persist-credentials: false`.
- Release không publish PyPI crates.io hoặc GHCR; chỉ đính kèm artefact vào GitHub Release.
- Không push branch tag hoặc tạo release trong phiên local này.

## Tiêu chí hoàn thành

- Test cấu trúc workflow và kiểm tra version đều đạt.
- YAML hợp lệ, actionlint không báo lỗi, pre-commit và foundation check đạt.
- Các lệnh lint type test build hiện có được chạy local trong phạm vi môi trường cho phép.
- Release asset có tên chứa version và target; file SHA256SUMS bao phủ toàn bộ artefact phát hành.
