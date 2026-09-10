import threading
from typing import Any
from aegisx_agent.events import Observation
from aegisx_agent.collectors.base import Collector

try:
    from bcc import BPF
except ImportError:
    BPF = None

BPF_PROGRAM = """
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <linux/fs.h>

struct data_t {
    u32 pid;
    u32 ppid;
    char comm[TASK_COMM_LEN];
    char filename[256];
};

BPF_PERF_OUTPUT(events);

int syscall__execve(struct pt_regs *ctx,
    const char __user *filename,
    const char __user *const __user *argv,
    const char __user *const __user *envp)
{
    struct data_t data = {};
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    data.pid = bpf_get_current_pid_tgid() >> 32;
    
    // Read PPID safely
    bpf_probe_read_kernel(&data.ppid, sizeof(data.ppid), &task->real_parent->tgid);

    bpf_get_current_comm(&data.comm, sizeof(data.comm));
    bpf_probe_read_user_str(&data.filename, sizeof(data.filename), (void *)filename);

    events.perf_submit(ctx, &data, sizeof(data));
    return 0;
}
"""


# Global singleton instance
_GLOBAL_EBPF_INSTANCE = None

class EBPFProcessCollector(Collector):
    """
    Real-time Process Execution Collector using eBPF (BCC).
    Requires Root privileges and the `bcc` python library.
    """
    source = "ebpf_process"

    def __new__(cls) -> 'EBPFProcessCollector':
        global _GLOBAL_EBPF_INSTANCE
        if _GLOBAL_EBPF_INSTANCE is None:
            _GLOBAL_EBPF_INSTANCE = super().__new__(cls)
            _GLOBAL_EBPF_INSTANCE._initialized = False
        return _GLOBAL_EBPF_INSTANCE

    def __init__(self) -> None:
        if getattr(self, '_initialized', False):
            return
            
        self._observations: list[Observation] = []
        self._lock = threading.Lock()
        self._bpf: Any = None
        self._running = False
        self._thread: threading.Thread | None = None

        if BPF is None:
            raise RuntimeError("BCC library is not installed or not running as Root. eBPF Collector cannot start.")
            
        self._initialized = True
        self.start()

    def start(self) -> None:
        if self._running:
            return
            
        self._bpf = BPF(text=BPF_PROGRAM)
        execve_fnname = self._bpf.get_syscall_fnname("execve")
        self._bpf.attach_kprobe(event=execve_fnname, fn_name="syscall__execve")

        def print_event(cpu: Any, data: Any, size: Any) -> None:
            event = self._bpf["events"].event(data)
            obs = Observation(
                event_type="process.started",
                source=self.source,
                data={
                    "pid": event.pid,
                    "ppid": event.ppid,
                    "name": event.comm.decode('utf-8', 'replace'),
                    "executable": event.filename.decode('utf-8', 'replace'),
                }
            )
            with self._lock:
                self._observations.append(obs)

        self._bpf["events"].open_perf_buffer(print_event)
        self._running = True
        self._thread = threading.Thread(target=self._poll_loop, daemon=True)
        self._thread.start()

    def _poll_loop(self) -> None:
        while self._running:
            try:
                self._bpf.perf_buffer_poll(timeout=500)
            except Exception:
                pass

    def stop(self) -> None:
        self._running = False
        if self._thread:
            self._thread.join(timeout=1.0)
        if self._bpf:
            self._bpf.cleanup()

    def collect(self) -> list[Observation]:
        with self._lock:
            # Drain the queue
            batch = self._observations
            self._observations = []
            return batch
