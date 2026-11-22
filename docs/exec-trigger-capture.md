# Thu thập argv theo kích hoạt exec — đóng cửa sổ đua `exec`

## Vì sao cần

Đo lường (xem [validation/2026-11-16-detection-measurement.md](validation/2026-11-16-detection-measurement.md))
cho thấy ~4–7% bỏ lỡ reverse shell **không phải** do tiến trình quá ngắn — ở poll
5 ms recall gần 100% với mọi thời gian sống xuống tới 1 ms, vì tiến trình `bash` có
chi phí khởi động cố định. Phần bỏ lỡ đến từ **đua thời điểm lúc `exec`**: tiến trình
con hoàn tất/đổi argv ngay khi khởi tạo, nên ảnh chụp định kỳ đôi khi bắt được trạng
thái trung gian chưa khớp luật.

**Cách sửa đúng:** khi eBPF báo một sự kiện `exec`, **đọc `/proc` cho đúng pid đó
ngay lập tức**, thay vì chờ nhịp chụp kế tiếp. Đây cũng là **điều kiện để bật
auto-chặn** (`aegisx live --respond --arm` tự động) an toàn.

## Cơ chế đã làm (có test)

`ProcessCollector.snapshot_pid(pid) -> ProcessSnapshot`
([apps/agent/src/aegisx_agent/collectors/process.py](../apps/agent/src/aegisx_agent/collectors/process.py))
đọc **một** tiến trình theo pid, **tái dùng y nguyên** quy tắc bounding và định danh
của ảnh chụp đầy đủ, nên Observation sinh ra **giống hệt** đường chụp định kỳ. Đưa
kết quả qua `CommandLineObservationTracker.observe()` sẽ cho ra sự kiện
`process.command_line_observed` — nhưng **không phải chờ nhịp chụp**.

Kiểm thử: [apps/agent/tests/test_exec_capture.py](../apps/agent/tests/test_exec_capture.py)
— chứng minh bắt được argv của tiến trình vừa sinh, ra đúng Observation, và pid đã
biến mất thì trả về rỗng. Toàn bộ 439 test agent vẫn qua (thay đổi chỉ-thêm).

## Điểm nối (cần môi trường eBPF/root để nghiệm thu đầu-cuối)

Trong vòng lặp của `ProcessTelemetryCoordinator`
([realtime/coordinator.py](../apps/agent/src/aegisx_agent/realtime/coordinator.py)),
nhánh xử lý `LifecycleMessage`: sau khi đã ghi bản ghi kernel, nếu đây là sự kiện
**exec** thì kích hoạt một lần chụp theo pid và nạp ngay:

```python
# trong _dispatch(), nhánh isinstance(message, LifecycleMessage):
if message.record.kind is KernelEventKind.EXEC and self._pid_snapshot_provider is not None:
    try:
        snap = await self._pid_snapshot_provider(message.record.identity.tgid)
        obs = self._command_line_tracker.observe(snap)
        if obs:
            await self._store.enqueue_batch([normalize_observation(o) for o in obs])
    except Exception:  # bắt rộng: lỗi chụp KHÔNG được làm vỡ luồng vòng đời
        logger.warning("exec_triggered_capture_failed")
```

Trong đó `_pid_snapshot_provider` là một tham số tùy chọn của coordinator
(`Callable[[int], Awaitable[ProcessSnapshot]] | None = None`, **mặc định tắt** để
không đổi hành vi hiện tại), được truyền từ `runner.py` bằng
`collector.snapshot_pid`. `record.identity.tgid` là pid cần đọc; `record.kind` phân
biệt exec với fork/exit (xem [realtime/normalization.py](../apps/agent/src/aegisx_agent/realtime/normalization.py)).

**Lưu ý:** phần nạp chương trình eBPF cần **root/CAP_BPF**, nên bước nghiệm thu
đầu-cuối (đo lại recall với kích hoạt exec để kỳ vọng tiến gần 100%) phải chạy trong
môi trường có quyền. Primitive và test đã sẵn sàng; việc còn lại là bật cờ và đo.

## Nghiệm thu đầu-cuối trên eBPF thật (2026-11-22) — ĐÍNH CHÍNH GIẢ THUYẾT

Đã nối dây (`pid_snapshot_provider` trong [coordinator.py](../apps/agent/src/aegisx_agent/realtime/coordinator.py)
và [service.py](../apps/agent/src/aegisx_agent/service.py)), nạp helper eBPF bằng root
trên host `7.2.8-200.fc44.x86_64`, agent ở trạng thái **Enhanced realtime healthy**, rồi
đo **độ trễ từ lúc `exec` tới lúc đọc được `/proc`** và **tỉ lệ bắt kịp** (pid còn sống)
bằng log tạm trong nhánh exec của coordinator (100 mẫu exec thật, tiến trình ngắn).

| Chỉ số | Giá trị đo |
|---|---|
| Độ trễ exec→đọc /proc | min 9 ms · **p50 275 ms** · p90 ~750 ms · p99/max ~910 ms |
| Tỉ lệ pid còn sống khi đọc | **~9%** (91% tiến trình ĐÃ thoát trước khi đọc kịp) |

**Kết luận trung thực (ngược với kỳ vọng ban đầu):** exec-trigger **KHÔNG đóng được
cửa sổ đua `exec`** cho tiến trình ngắn. Lý do: đường helper→socket→coordinator là
**theo lô (batched)**, độ trễ trung vị ~275 ms — lớn hơn hàng trăm lần so với cửa sổ
đua vài mili-giây. Khi coordinator nhận được sự kiện exec và đọc `/proc`, phần lớn tiến
trình ngắn đã thoát, nên `snapshot_pid` trả về rỗng.

**Giá trị thực tế của cơ chế đã làm:** nó *đúng và vô hại*, và vẫn **bổ sung được argv
cho tiến trình sống trung bình (~0,3–30 s)** vốn rơi vào giữa hai lần chụp đối soát định
kỳ (~30 s). Đó là lợi ích biên có thật, nhưng **không phải** mức "recall tiến gần 100%".

**Cách sửa đúng để thật sự đóng cửa sổ đua** (việc lớn hơn, chưa làm):
1. **Bắt argv ngay trong kernel** tại `sched_process_exec` của helper eBPF (đọc
   `bprm->argv`/`__d_path`), gửi kèm bản ghi exec — không phụ thuộc đọc `/proc` trễ.
2. Hoặc **đường poll /proc riêng, nhịp mili-giây** chỉ cho argv (lab đã cho thấy poll
   5 ms bắt được tiến trình 20 ms ở ~98%), tách khỏi dòng sự kiện eBPF theo lô.

**Hệ quả cho auto-chặn:** vì recall argv trên đường realtime **chưa** được nâng như kỳ
vọng, **auto-chặn vẫn PHẢI để tắt**. Không bật `aegisx live --respond --arm` tự động
dựa trên cơ chế này.

## Giải pháp đúng đã làm: bắt argv TRONG KERNEL (2026-11-22) — ĐÃ ĐÓNG CỬA SỔ ĐUA

Thay vì đọc `/proc` ở userspace (trễ 275 ms), nay **bắt argv ngay trong chương trình
eBPF** tại `sched_process_exec`, đọc từ `mm->arg_start..arg_end` của tiến trình mới
(đúng vùng mà `/proc/pid/cmdline` phơi ra). argv **đi kèm chính sự kiện exec**, không
phụ thuộc đọc `/proc` sau đó — nên **không còn cửa sổ đua**.

**Đường đi end-to-end (đã nối + test):**
- C eBPF: [process_lifecycle.bpf.c](../components/ebpf-helper/bpf/process_lifecycle.bpf.c)
  và [process_exec_provenance.bpf.c](../components/ebpf-helper/bpf/process_exec_provenance.bpf.c)
  — `capture_cmdline()` đọc `mm->arg_start..arg_end` (≤256 byte) bằng một
  `bpf_probe_read_user` có chặn, lưu vào `cmdline`/`cmdline_len` trong record
  ([.h](../components/ebpf-helper/bpf/process_lifecycle.h), ABI 584 byte).
- Rust helper: [probe.rs](../components/ebpf-helper/src/probe.rs) parse record,
  [main.rs](../components/ebpf-helper/src/main.rs) tách NUL → mảng argv (≤64, ≤4096 ký
  tự) thêm vào payload `PROCESS_EXEC`.
- Agent: [protocol.py](../apps/agent/src/aegisx_agent/realtime/protocol.py)/
  [types.py](../apps/agent/src/aegisx_agent/realtime/types.py) nhận `command_line`;
  [normalization.py](../apps/agent/src/aegisx_agent/realtime/normalization.py) đưa vào
  sự kiện `process.exec_observed`.
- API: [schemas/event.py](../apps/api/src/aegisx_api/schemas/event.py)
  `ProcessExecObservedData.command_line` (mặc định rỗng, chặn 4096 ký tự) → lưu
  PostgreSQL.

**Nghiệm thu trên eBPF thật (root, host 7.2.8-200.fc44, agent healthy):**
- **100%** sự kiện `exec_observed` mang argv đầy đủ (đo trên cửa sổ chỉ gồm helper mới).
- Bắt được cả tiến trình **cực ngắn**: `/bin/echo` (vài µs) và `bash -c ':'` — đúng loại
  trước đây lọt cửa sổ đua — với argv nguyên vẹn trong DB.
- (Con số "0,5%" đo ở lần mm đầu tiên là **ảo giác đo lường**: cửa sổ 10 phút khi đó
  còn lẫn sự kiện rỗng từ các phiên helper cũ; đo trên cửa sổ sạch cho 100%.)

**Lưu ý kỹ thuật quan trọng:** phải đọc `mm->arg_start`, **không** phải `bprm->p`. Tại
`sched_process_exec`, `bprm->p` đã cũ/được giải phóng nên đọc hầu như thất bại; còn
`mm->arg_start..arg_end` đã được kernel điền xong và đọc được ổn định.

**Hệ quả cho auto-chặn:** đây là **tiền đề kỹ thuật** để nâng recall argv trên đường
realtime. Tuy nhiên **vẫn chưa bật auto-chặn**: cần đo lại recall/FP đầu-cuối với argv
từ kernel (và để luật tiêu thụ `command_line` của `exec_observed`) trước khi cân nhắc
`--arm`. Đóng cửa sổ đua là điều kiện cần, chưa phải điều kiện đủ.
