# Cài và sử dụng WSL2 cho kiểm thử

**Cập nhật 15/12/2026:** đã có user kiểm thử `aegisx-test`, UID 1000, mật khẩu khóa và không sudo; snapshot/cache nằm trong home Linux. Mở bằng `wsl -d Ubuntu-24.04 -u aegisx-test`. Xem [hướng dẫn chạy lại baseline](ho-so/12-CHAY-LAI-BASELINE.md) cho môi trường đã chuẩn bị. Các bước cài ban đầu bên dưới được giữ làm tài liệu tham khảo.

## Trạng thái máy lúc kiểm tra 14/12/2026

Windows 11 Pro, build 26300. `wsl --status` báo mặc định WSL version 2. Ban đầu chỉ thấy distribution `docker-desktop` (Stopped, version 2). Đây là distribution do Docker Desktop quản lý; dùng Ubuntu riêng để thực hành.

Kết quả cài thực tế được ghi trong [nhật ký môi trường](baseline/environment.md). Lệnh trong tài liệu là hướng dẫn; chỉ nhật ký mới xác nhận bước nào đã thực hiện.

**Cập nhật cuối phiên:** Ubuntu-24.04 đã được cài thành công bằng `--web-download --no-launch`, exit code 0. Bạn không cần cài lại. Bắt đầu bằng `wsl -d Ubuntu-24.04` trong PowerShell để khởi tạo tài khoản Linux.

## Hoàn tất Ubuntu từ PowerShell

Nếu Ubuntu chưa được cài:

```powershell
wsl --install -d Ubuntu-24.04 --no-launch
```

Nếu phương thức mặc định chờ lâu mà không có tiến độ, có thể hủy đúng lệnh cài bằng Ctrl+C rồi dùng `wsl --install -d Ubuntu-24.04 --web-download --no-launch`. Không mở đồng thời nhiều lệnh cài cho cùng một distribution. Nên chạy trong terminal tương tác để nhìn thấy tiến độ.

Ubuntu 24.04 phù hợp yêu cầu Python 3.12 của dự án. Nếu Windows yêu cầu quyền quản trị, mở PowerShell bằng Run as administrator và chạy lại. Chỉ khởi động lại máy nếu trình cài yêu cầu, sau khi lưu công việc.

```powershell
wsl --list --verbose
wsl -d Ubuntu-24.04
```

Lần đầu Ubuntu có thể yêu cầu tạo username và password Linux; bạn tự nhập. Khi gõ password, terminal không hiện ký tự là bình thường. Đây là tài khoản Linux riêng với tài khoản Windows. Nếu danh sách cho thấy Ubuntu version 1, thoát Ubuntu rồi chạy `wsl --set-version Ubuntu-24.04 2` trong PowerShell.

Luôn mở bằng `wsl -d Ubuntu-24.04`, vì distribution mặc định hiện là `docker-desktop`. Không cần đổi mặc định để sử dụng Ubuntu.

## Bên trong Ubuntu

```bash
whoami
cat /etc/os-release
uname -r
sudo apt update
sudo apt install -y python3.12 python3.12-venv python3-pip git make curl ca-certificates
python3.12 --version
```

Cài uv vào tài khoản Linux bằng pip trong venv riêng:

```bash
python3.12 -m venv ~/.local/share/aegisx-test-tools
~/.local/share/aegisx-test-tools/bin/python -m pip install uv
export PATH="$HOME/.local/share/aegisx-test-tools/bin:$PATH"
uv --version
```

Mỗi terminal mới cần chạy lại dòng `export PATH=...` trước khi chạy test. Cài này không dùng Python/venv Windows và không sửa dependency của dự án. Runner bên dưới dùng `uv --frozen` để giữ lockfile.

## Tạo bản thực hành riêng trong filesystem Linux

Đường dẫn ổ D: trong WSL là `/mnt/d`. Chỉ đọc mã gốc, tạo bản sao dưới home Linux để tách file phát sinh và có hiệu năng filesystem phù hợp:

```bash
cd /mnt/d/IT/ITCLASS/KTPM/BTL/AegisX
python3.12 kiem-thu/scripts/workspace.py verify
python3.12 kiem-thu/scripts/workspace.py prepare --destination ~/aegisx-kiem-thu
```

Lệnh prepare kiểm tra SHA-256 bản Windows, rồi dùng `git archive` lấy tất cả tệp của đúng commit đã đóng băng (gồm test, fixture, lock và tài liệu), bảo toàn nội dung và quyền executable theo Git. SHA-256 bản Git được kiểm tra riêng vì checkout Windows hiện có CRLF còn shell script trong Git dùng LF; mã gốc Windows không bị chuyển đổi. Không sao chép `.env`, `.venv`, cache hay file chưa được Git quản lý. Đích phải chưa tồn tại. Bản sao không chứa `.git`; commit gốc được lưu trong baseline. Không chạy `make check` dựa trên Git trong bản sao này. Thay đổi chưa commit ở mã gốc sẽ bị lệnh verify phát hiện, không tự nhập vào bản thực hành.

## Khi bạn sẵn sàng chạy test có sẵn

Các lệnh dưới đây dành cho bước tiếp theo; không cần chạy toàn bộ ngay:

```bash
# Đứng tại thư mục gốc dự án trên /mnt/d như trên.
python3.12 kiem-thu/scripts/workspace.py run --destination ~/aegisx-kiem-thu --suite launcher --collect-only
python3.12 kiem-thu/scripts/workspace.py run --destination ~/aegisx-kiem-thu --suite launcher
python3.12 kiem-thu/scripts/workspace.py run --destination ~/aegisx-kiem-thu --suite api
python3.12 kiem-thu/scripts/workspace.py run --destination ~/aegisx-kiem-thu --suite agent
python3.12 kiem-thu/scripts/workspace.py verify
```

Mỗi lần chạy lưu log, JUnit XML, thông tin môi trường, câu lệnh và exit code trong `~/aegisx-kiem-thu/results/`. Runner chạy nguyên bộ test của từng thành phần, không sửa test và không tự bật biến native/database. `--collect-only` vẫn cần tải dependency, có thể import code và không phải kết quả thực thi test.

Runner không cài/bật service theo dõi. Test gốc có thể chạy subprocess/fixture trong môi trường thực hành; nếu thất bại, giữ log để phân tích, không sửa source để có số PASS đẹp.

PostgreSQL tích hợp, Docker integration, Rust/eBPF và lab đầu cuối sẽ chuẩn bị riêng ở yêu cầu tiếp theo. Hiện chưa cần chạy `install-aegisx` vì installer có thể thiết lập giám sát và systemd service. Để kiểm tra khả năng native ở bước sau: `uname -r`, `test -r /sys/kernel/btf/vmlinux`, `ps -p 1 -o comm=`; các kiểm tra này chưa đủ để kết luận helper hoạt động.

## Lệnh WSL thường dùng

| Nơi chạy | Lệnh | Công dụng |
|---|---|---|
| PowerShell | `wsl --list --verbose` | Xem distribution và version |
| PowerShell | `wsl -d Ubuntu-24.04` | Vào Ubuntu |
| Ubuntu | `pwd`, `ls`, `cd ~` | Xem và đổi thư mục |
| Ubuntu | `explorer.exe .` | Mở thư mục hiện tại bằng Windows Explorer |
| Ubuntu | `exit` | Rời shell Linux |

Không cần `wsl --shutdown` trong quy trình này vì sẽ dừng cả các distribution khác, kể cả backend Docker.

Nguồn chính thức: [cài WSL](https://learn.microsoft.com/windows/wsl/install), [lệnh WSL](https://learn.microsoft.com/windows/wsl/basic-commands), [filesystem WSL](https://learn.microsoft.com/windows/wsl/filesystems). Microsoft khuyến nghị lưu dự án thao tác bằng công cụ Linux trong filesystem Linux để có hiệu năng tốt hơn.
