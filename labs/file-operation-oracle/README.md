# Đối chứng thao tác file — chưa phải bài test phát hiện ransomware

Chạy bằng Python trên Linux, không cần sudo hay cài thư viện:

```bash
python labs/file-operation-oracle/oracle.py
python -m unittest discover -s labs/file-operation-oracle -v
```

Script chỉ tạo thư mục tạm riêng và một file giả dưới 1 KiB. Nó thực hiện
`write`, `pwrite`, `writev`, thử ghi qua descriptor chỉ đọc (phải thất bại),
đổi tên, cắt ngắn và ghi qua `mmap`; kiểm tra nội dung nội bộ rồi dọn thư mục
do chính nó tạo. Không nhận đường dẫn đích, không đụng tài liệu thật, không mã hóa,
không tải mẫu mã độc, không kết nối mạng hay thay đổi quyền hệ thống.

JSON ghi kết quả thực tế của từng thao tác, kích thước, khoảng thời gian monotonic
và kết quả kiểm tra; không chứa nội dung file. Mã thoát 0 chỉ có nghĩa bộ đối chứng
đã chạy đúng và dọn xong. `collector_verified=false` luôn được giữ: **chưa chứng minh
AegisX thu được thao tác nào, chưa phải điểm phát hiện hay kết luận mã độc**.

`userspace_device/inode` là kết quả fstat trong userspace, không phải khóa kernel
đã chuẩn hóa. PID không phải định danh process incarnation; khoảng thời gian là
khoảng bao gồm cả bước kiểm tra, không phải timestamp kernel. Không so inode giữa
hai lần chạy vì filesystem có thể tái sử dụng inode.

Trong native acceptance sau này, cần chạy collector trước rồi đối chiếu độc lập:
byte trả về, thao tác thất bại không thành ghi thành công, không đếm writev hai lần,
actor đúng và loss được báo. `mmap` là đối chứng blind spot: hook write syscall
không tự chứng minh đã bắt được thay đổi qua memory mapping. Rename/truncate
cũng cần hook riêng. Bộ này chưa tạo short write, I/O async, inode reuse,
mount namespace, shared FD nhiều process hay kiểm tra hiệu năng tải lớn.
