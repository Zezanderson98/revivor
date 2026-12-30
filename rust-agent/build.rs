use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        return;
    }

    println!("cargo:rerun-if-changed=../ebpf-sensor/revivor.bpf.c");
    println!("cargo:rerun-if-changed=../ebpf-sensor/vmlinux.h");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let project_dir = manifest_dir.join("..");
    let source = project_dir.join("ebpf-sensor/revivor.bpf.c");
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let object = out_dir.join("revivor.bpf.o");
    let vmlinux = project_dir.join("ebpf-sensor/vmlinux.h");

    if !vmlinux.is_file() {
        panic!(
            "{} is missing; generate it with 'bpftool btf dump file /sys/kernel/btf/vmlinux format c > ebpf-sensor/vmlinux.h'",
            vmlinux.display()
        );
    }

    let status = Command::new(env::var("CLANG").unwrap_or_else(|_| "clang".to_string()))
        .arg("-target")
        .arg("bpf")
        .arg("-D__TARGET_ARCH_x86")
        .arg("-O2")
        .arg("-g")
        .arg("-I")
        .arg(project_dir.join("ebpf-sensor"))
        .arg("-I")
        .arg("/usr/include")
        .arg("-I")
        .arg("/usr/include/x86_64-linux-gnu")
        .arg("-c")
        .arg(&source)
        .arg("-o")
        .arg(&object)
        .status()
        .expect("failed to execute clang");

    if !status.success() {
        panic!("failed to compile ebpf-sensor/revivor.bpf.c");
    }
    println!("cargo:rustc-env=REVIVOR_BPF_OBJECT={}", object.display());
}
