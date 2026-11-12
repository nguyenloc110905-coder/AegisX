use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=protocol/golden-v1.json");
    println!("cargo:rerun-if-changed=bpf/process_lifecycle.bpf.c");
    println!("cargo:rerun-if-changed=bpf/process_lifecycle.h");
    println!("cargo:rerun-if-changed=bpf/process_exec_provenance.bpf.c");
    println!("cargo:rerun-if-changed=bpf/process_exec_provenance.h");
    println!("cargo:rerun-if-changed=bpf/credential_changes.bpf.c");
    println!("cargo:rerun-if-changed=bpf/credential_changes.h");
    println!("cargo:rerun-if-changed=bpf/file_writes.bpf.c");
    println!("cargo:rerun-if-changed=bpf/file_writes.h");
    println!("cargo:rerun-if-changed=/sys/kernel/btf/vmlinux");
    println!("cargo:rerun-if-env-changed=AEGISX_BPFTOOL");
    println!("cargo:rerun-if-env-changed=AEGISX_CLANG");

    let output_dir = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo must define OUT_DIR"));
    let bpftool = env::var_os("AEGISX_BPFTOOL").unwrap_or_else(|| "bpftool".into());
    let btf = Command::new(bpftool)
        .args([
            "btf",
            "dump",
            "file",
            "/sys/kernel/btf/vmlinux",
            "format",
            "c",
        ])
        .output()
        .expect("bpftool is required to generate the CO-RE vmlinux header");
    assert!(
        btf.status.success(),
        "bpftool could not read kernel BTF: {}",
        String::from_utf8_lossy(&btf.stderr)
    );
    fs::write(output_dir.join("vmlinux.h"), btf.stdout)
        .expect("could not write generated vmlinux header");

    let object = output_dir.join("process_lifecycle.bpf.o");
    let mut builder = libbpf_cargo::SkeletonBuilder::new();
    builder
        .source("bpf/process_lifecycle.bpf.c")
        .obj(&object)
        .clang_args([format!("-I{}", output_dir.display()), "-Ibpf".to_owned()]);
    if let Some(clang) = env::var_os("AEGISX_CLANG") {
        builder.clang(clang);
    }
    builder.build().expect("could not compile CO-RE BPF object");

    let mut provenance = libbpf_cargo::SkeletonBuilder::new();
    provenance
        .source("bpf/process_exec_provenance.bpf.c")
        .obj(output_dir.join("process_exec_provenance.bpf.o"))
        .clang_args([format!("-I{}", output_dir.display()), "-Ibpf".to_owned()]);
    if let Some(clang) = env::var_os("AEGISX_CLANG") {
        provenance.clang(clang);
    }
    provenance
        .build()
        .expect("could not compile enriched lifecycle object");

    let object = output_dir.join("credential_changes.bpf.o");
    let mut builder = libbpf_cargo::SkeletonBuilder::new();
    builder
        .source("bpf/credential_changes.bpf.c")
        .obj(&object)
        .clang_args([format!("-I{}", output_dir.display()), "-Ibpf".to_owned()]);
    if let Some(clang) = env::var_os("AEGISX_CLANG") {
        builder.clang(clang);
    }
    builder
        .build()
        .expect("could not compile credential CO-RE BPF object");

    let mut writes = libbpf_cargo::SkeletonBuilder::new();
    writes
        .source("bpf/file_writes.bpf.c")
        .obj(output_dir.join("file_writes.bpf.o"))
        .clang_args([format!("-I{}", output_dir.display()), "-Ibpf".to_owned()]);
    if let Some(clang) = env::var_os("AEGISX_CLANG") {
        writes.clang(clang);
    }
    writes
        .build()
        .expect("could not compile file-write BPF object");
}
