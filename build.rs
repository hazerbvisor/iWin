//! Only these first-party samples are translated, at Cargo build time.
//! No guest code is executed by the build script.
#[allow(dead_code)]
#[path = "src/dvrt.rs"]
mod dvrt;
#[allow(dead_code)]
#[path = "src/ir.rs"]
mod ir;
#[allow(dead_code)]
#[path = "src/pe.rs"]
mod pe;
#[allow(dead_code)]
#[path = "src/unwind.rs"]
mod unwind;
use std::{env, fmt::Write, fs, path::PathBuf};
fn main() {
    println!("cargo:rerun-if-changed=src/ir.rs");
    println!("cargo:rerun-if-changed=src/pe.rs");
    println!("cargo:rerun-if-changed=src/dvrt.rs");
    println!("cargo:rerun-if-changed=src/unwind.rs");
    let mut src = String::from("fn compiled(id:usize,rva:u64)->Res<Instruction>{match (id,rva){\n");
    let mut lookup = String::from("fn identify(bytes:&[u8])->Res<usize>{\n");
    for (id, name) in [
        "hello.exe",
        "services.exe",
        "draw.exe",
        "modules/client.exe",
        "modules/wp-core.dll",
        "modules/wp-forward.dll",
        "attach/attach-root.exe",
        "attach/attach-fail.exe",
        "attach/wp-attach-dep.dll",
        "attach/wp-attach-root.dll",
        "attach/wp-attach-fail.dll",
        "tls/tls-root.exe",
        "tls/tls-linked.exe",
        "tls/tls-thread.exe",
        "tls/wp-tls.dll",
        "tls-lifecycle/tls-root.exe",
        "tls-lifecycle/tls-linked.exe",
        "tls-lifecycle/tls-forbidden.exe",
        "tls-lifecycle/wp-tls-lifecycle.dll",
        "tls-lifecycle/tls-main-exit.exe",
        "sync/sync-root.exe",
        "sync/sync-handoff.exe",
        "vmem/vmem-root.exe",
        "vmem/vmem-nt-root.exe",
        "vmem/vmem-shared.exe",
        "heap/heap-root.exe",
        "heap/heap-retained.exe",
        "environment/environment-root.exe",
        "environment/environment-linked.exe",
        "input/input-root.exe",
        "input/input-foreign-dc.exe",
        "unwind/unwind-root.exe",
        "unwind/unwind-full-root.exe",
    ]
    .iter()
    .enumerate()
    {
        let path = format!("fixtures/{name}");
        println!("cargo:rerun-if-changed={path}");
        let bytes = fs::read(&path).unwrap();
        let image = if name.ends_with(".dll") {
            pe::load_dll_for_attach(&bytes, None)
        } else {
            pe::load(&bytes, None)
        }
        .unwrap();
        writeln!(lookup,"if bytes==include_bytes!(concat!(env!(\"CARGO_MANIFEST_DIR\"),\"/{path}\")){{return Ok({id})}}").unwrap();
        for s in image.sections.iter().filter(|s| s.execute) {
            assert!(s.size <= 65536 && !s.write && s.size % 4 == 0);
            assert!(image
                .imports
                .iter()
                .all(|i| i.iat + 8 <= s.rva || i.iat >= s.rva + s.size));
            for (index, chunk) in image.bytes[s.rva..s.rva + s.size]
                .chunks_exact(4)
                .enumerate()
            {
                let rva = (s.rva + index * 4) as u64;
                let insn = ir::decode(u32::from_le_bytes(chunk.try_into().unwrap()));
                // Typed integer fields and enum variants only. The PE supplies no source text.
                writeln!(src, "({id},{rva})=>Ok({insn:?}),").unwrap();
            }
        }
    }
    src.push_str("_=>Err(format!(\"no precompiled instruction at RVA {:#x}\",rva)),}}\n");
    lookup.push_str("Err(\"Compiled mode requires an exact bundled WinPad sample\".into())}\n");
    fs::write(
        PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("aot.rs"),
        src + &lookup,
    )
    .unwrap();
}
