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
