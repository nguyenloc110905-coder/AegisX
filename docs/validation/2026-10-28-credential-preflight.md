# Credential foundation preflight — 2026-10-28

Plan approved; execution branch `feature/credential-change-foundation` starts from
aaecf7e. Task1 is NOT complete. No credential collector/rule is implemented yet.

Read-only environment checks:

| Prerequisite | Observation |
| --- | --- |
| Rust Cargo | Available at `/home/nguyenloc/.cargo/bin/cargo`; no new build attempted. |
| Kernel BTF | `/sys/kernel/btf/vmlinux` readable. |
| KVM device | `/dev/kvm` exists; this alone does not prove a usable/authorized VM. |
| Clang/BPF tool | `command -v` and expected paths found neither; `rpm -q clang bpftool` says both not installed. |
| VM tooling | virsh/qemu-system-x86_64 not in PATH; qemu-kvm/libvirt-daemon-kvm packages not installed. |
| VM target | None identified/authorized. Standard user/system libvirt image directories absent; remote or differently managed VMs are not ruled out. |

The earlier October verification used Clang/bpftool, but that historical result is
not proof they remain installed today. Tool absence is an environment blocker,
not a failing feature test or proof the new hook is unsupported.

Read-only checks did not change services, installed helper/consent, capabilities,
database, journal, packages or user files. No privilege-transition fixture was run
on the daily host. Source changes: none. Plan headings were normalized to `Task 1`
format because the execution task-brief parser rejected `Task1`; semantics unchanged.

Required next authorization: prepare a build toolchain and designate/create one
disposable Linux VM for native tests. Package installation/admin authentication
and VM resource allocation must be explicit; no chat password or sudo-S. Installing
tools alone does not satisfy native acceptance. Do not proceed to Task2 without
the capability-bounded VM capture proof required by the approved plan.
