# Cài và vận hành lab AegisX trên máy RAM8GB

Đây là runbook cho lab đã dựng ngày2026-11-04, không phải gói phát hành độc lập.
[Kết quả và lỗi chưa sửa](validation/2026-11-04-low-memory-vm-results.md).
Không dùng lab làm máy làm việc, không lưu dữ liệu cá nhân trong guest.

## 1. Người dùng chạy gì ngay bây giờ?

Trên **host**, mở terminal:

```bash
cd ~/.local/state/aegisx-lab/lowmem-20261104
./start-stack
./ssh cat .local/state/aegisx/agent-runtime.json
./lab-query detections --limit 10
./lab-query candidates --limit 10
./lab-query incidents --limit 10
./lab-query show candidate b25fd5af-b8c5-401e-a13d-e47b984c21a4
```

`start-stack` chỉ khởi động lab riêng, không chạy lại test tấn công. Có check RAM
trước cold start; thiếu khoảng2GiB khả dụng thì đóng bớt ứng dụng, không bỏ guard.
Chờ heartbeat mới báo REALTIME_HEALTHY, provenance/credentials active, lost0 và
delivery delivered; một lần systemd báo active chưa đủ.

`lab-query` là wrapper lab, **không phải lệnh mới của AegisX public CLI**.
Nó đọc PostgreSQL test55441, không đọc DB hằng ngày5432. Nhìn cột rule/reason và
mở Event/Candidate để xem bằng chứng, không cần duyệt hàng nghìn Event:

```bash
./lab-query detections --rule EXEC_ZERO_LINK_FILE --limit 10
./lab-query show event e7491a71-a735-52ab-8529-ce5e31e80ad1
./lab-query watch --interval 5 --count 3
```

`show` dùng tên **số ít**: device,event,detection,candidate,incident.
`watch` chỉ đọc tóm tắt; Ctrl+C dừng xem, không dừng collector.
`status/watch` có trường local_agent: wrapper lab cố ý để unknown vì agent ở VM,
không lấy heartbeat máy host gán cho guest. Xem runtime guest bằng lệnh SSH ở trên.

Vào guest và kiểm tra dữ liệu local:

```bash
./ssh
cd ~/AegisX
apps/agent/.venv/bin/aegisx-agent local-data-status
apps/agent/.venv/bin/aegisx-agent local-verify
systemctl --user status aegisx-endpoint-lab --no-pager
journalctl --user -u aegisx-endpoint-lab -n 20 --no-pager
exit
```

Không mở port ra LAN, không dùng token/key lab cho production. SSH private key
chỉ nằm trong thư mục lab700, cấp quyền vào guest dùng thử; không gửi nó vào chat.

Tắt và trả RAM:

```bash
./stop-stack
systemctl --user is-active aegisx-lowmem-vm
```

Chờ inactive trước copy/snapshot disk. Tắt giữ nguyên database, journal và identity.
VM host không tự bật khi host boot. Agent guest có user service enabled+linger,
tự chạy khi VM bật, kể cả chưa có SSH login. Guest `sudo reboot` khiến QEMU dừng
do cấu hình no-reboot; dùng host `./start-stack` để boot lại VM.

## 2. Đã cài theo các bước nào?

1. Kiểm tra RAM/swap, /dev/kvm, QEMU và dung lượng; không cài thêm phần mềm host.
2. Tạo qcow2 overlay20GiB từ base Ubuntu Server24.04 được giữ read-only; lưu
   snapshot nội bộ `pre-aegisx-install` trước provisioning.
3. Cloud-init tạo user lab và key SSH riêng, tắt root/password SSH; không tải
   package trong guest bị cách ly. Guest lab được sudo không mật khẩu **chỉ trong
   VM disposable**; đây không phải chính sách tài khoản production.
4. Export source2084024 bằng git archive. Build wheels agent/launcher trên host;
   tải wheels dependencies Python3.12 theo lock; chuyển qua SCP cùng uv/helper.
5. Guest dùng uv tạo venv từ Python3.12 hệ thống, cài wheels offline. Bỏ go-write
   trên source sau extract để installer không chấp nhận proof có thể bị group sửa.
6. Từ ordinary-user Python chạy:

   ```bash
   cd ~/AegisX
   apps/agent/.venv/bin/aegisx realtime-enable --yes
   apps/agent/.venv/bin/aegisx credentials-enable --yes
   apps/agent/.venv/bin/aegisx provenance-enable --yes
   apps/agent/.venv/bin/aegisx realtime-status
   apps/agent/.venv/bin/aegisx credentials-status
   apps/agent/.venv/bin/aegisx provenance-status
   ```

   Đây là consent đã được chủ lab giao chạy, không bỏ hỏi consent trên máy khách
   thật. Native proof trong installer pass trước enablement được ghi nhận.
7. Host tạo container PostgreSQL lab riêng, Alembic upgrade tới0008, chạy API
   riêng58039; SSH reverse tunnel guest58039→host58039. Không sửa DB/service daily.
8. Cài unit guest `aegisx-endpoint-lab.service`, enable+linger; unit gọi agent trực
   tiếp, không chạy full developer launcher trong guest. Realtime auto/heartbeat5s,
   polling/delivery5s dành cho lab, agent MemoryMax192MiB/CPUQuota40%.
9. Kiểm tra capture→SQLite→HTTP→PostgreSQL→Detection/Candidate và CLI, replay,
   disconnect/restart, boot. [Report](validation/2026-11-04-low-memory-vm-results.md).

Các wheel/archive/helper trong`artifacts/` chưa là signed release installer.
Việc dùng split guest-agent/host-backend nhằm tiết kiệm RAM, không có nghĩa user
mới tải bất kỳ file nào xuống là chạy được trên mọi máy.

## 3. Người chủ quản theo dõi và xử lý thế nào?

- Theo dõi coverage trước: heartbeat mới, không chỉ consent hoặc systemd active.
  Stale/degraded/deferred phải điều tra trước khi nói máy không có mối đe dọa.
- Đọc nhóm Detection/Candidate và evidence; risk không phải probability. Sudo,
  dev server, FDexec hay memfd hợp lệ có thể tạo low signal. Không tự block chúng.
- Theo dõi pending/quarantine/coverage gap và dung lượng. Không xóa queue chưa ACK.
  Chỉ prune sau dry-run; bằng chứng liên quan Candidate/Incident phải được bảo vệ.
- PostgreSQL chứa bản backend; journal endpoint chứa bản local. Cài split như lab
  không có nghĩa toàn bộ Detection Engine/Incident đã chạy độc lập offline ở guest.
- Lệnh đọc của operator hiện kết nối DB cấu hình; chưa có complete remote fleet
  authorization/coverage. Không public PostgreSQL hay API thử nghiệm này lên Internet.

## 4. Cập nhật đúng cách, không bịa lệnh upgrade

Chưa có `aegisx upgrade`/automatic signed update. Với bản source dùng hằng ngày:

1. Chốt commit/release đã review và test trong VM trước; không git pull tùy tiện
   vào bản đang chạy, không trộn source rule mới với API/schema cũ.
2. Stop service. Backup PostgreSQL bằng pg_dump và toàn bộ state endpoint sau
   dừng agent; giữ cả identity, credentials, SQLite/WAL khi phù hợp. Không commit
   token, backup hoặc .env. Backup được mã hóa/kiểm soát truy cập theo môi trường.
3. Checkout release ở thư mục riêng, chuẩn bị dependencies và migrations theo
   release notes. Nếu có destructive migration, phải có backup và đường restore.
4. Với developer launcher hiện tại: `aegisx service-install --yes` chuẩn bị lại
   dependencies/unit rồi `aegisx restart`. **Các lệnh này là flow monolithic,
   không áp dụng nguyên xi cho split endpoint unit của lab.**
5. Với lab split: thay wheel/source đã duyệt trong guest sau stop, giữ state;
   backend/migration cập nhật riêng; `systemctl --user restart aegisx-endpoint-lab`.
   Source candidate này chỉ là2084024, không tự theo main mới.
6. Nếu helper thay hash, chạy lại check và consent tính năng tương ứng sau stop;
   receipt cũ không tự cho phép helper mới. Python không chạy sudo/root.
7. Readiness+native smoke: Event mới, rule đúng, replay không duplicate, lost/gap,
   delivery và restart. Lỗi thì dừng rollout, rollback đúng source/wheels/helper
   và DB snapshot tương thích; không xóa evidence để làm màn hình trống.

Đợt này chỉ chứng minh thao tác backup/restore lab và boot/restart; chưa diễn tập
upgrade giữa hai release hay rollback schema production. Không hứa zero downtime.

## 5. Backup đã tạo và giới hạn

Thư mục private`~/.local/state/aegisx-lab/lowmem-20261104/artifacts/` có:

- `agent-state-private.tar.gz`: tạo sau dừng agent, **có token**, không chia sẻ.
- `lab-evidence-private.dump`: pg_dump custom-format; đã restore thử vào database
  `aegisx_restore_check` riêng, không overwrite evidence database.
- Report/script fixture và log; raw native cases khác với injected API unit tests.

Disk guest dùng backing file cố định; không xóa/move ảnh base hoặc guest disk
đang chạy. Internal snapshot trước cài chỉ rollback guest, không rollback DB host
đồng thời; không dùng nó như cross-system transactional backup.
