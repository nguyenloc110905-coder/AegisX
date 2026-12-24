use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=bpf/exec_guard.bpf.c");
    println!("cargo:rerun-if-changed=bpf/exec_guard.h");
    println!("cargo:rerun-if-changed=/sys/kernel/btf/vmlinux");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    let bpftool = env::var_os("AEGISX_BPFTOOL").unwrap_or_else(|| "bpftool".into());
    let btf = Command::new(bpftool)
        .args(["btf", "dump", "file", "/sys/kernel/btf/vmlinux", "format", "c"])
        .output()
        .expect("bpftool is required to generate the CO-RE vmlinux header");
    assert!(btf.status.success(), "bpftool could not read kernel BTF");
    fs::write(out.join("vmlinux.h"), btf.stdout).expect("write vmlinux.h");
    let mut builder = libbpf_cargo::SkeletonBuilder::new();
    builder
        .source("bpf/exec_guard.bpf.c")
        .obj(out.join("exec_guard.bpf.o"))
        .clang_args([format!("-I{}", out.display()), "-Ibpf".to_owned()]);
    builder.build().expect("could not compile the exec guard BPF object");
}
