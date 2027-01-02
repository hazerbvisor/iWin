//! Only these first-party samples are translated, at Cargo build time.
//! No guest code is executed by the build script.
#[path = "src/aot.rs"]
mod aot;
#[path = "src/compiler.rs"]
mod compiler;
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
    println!("cargo:rerun-if-changed=src/compiler.rs");
    println!("cargo:rerun-if-changed=src/aot.rs");
    println!("cargo:rustc-check-cfg=cfg(native_jit)");
    if env::var_os("CARGO_FEATURE_LLVM_JIT").is_some()
        && env::var("CARGO_CFG_TARGET_OS").unwrap() == "linux"
        && matches!(
            env::var("CARGO_CFG_TARGET_ARCH").unwrap().as_str(),
            "x86_64" | "aarch64"
        )
    {
        println!("cargo:rustc-cfg=native_jit");
    }
    let mut src = String::new();
    let mut cases = String::from("#[cfg(test)] static CASES:&[(usize,u64)]=&[");
    let mut sections =
        String::from("fn compiled(id:usize,rva:u64)->Res<Instruction>{ match (id,rva){\n");
    let mut entries = String::from(
        "fn prebuilt(id:usize,rva:u64)->Option<(usize,fn(&mut Cpu))>{match (id,rva){\n",
    );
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
        "syscall/syscall-root.exe",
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
            let code: Vec<_> = image.bytes[s.rva..s.rva + s.size]
                .chunks_exact(4)
                .map(|chunk| ir::decode(u32::from_le_bytes(chunk.try_into().unwrap())))
                .collect();
            // Only numeric fields and fixed enum names enter generated source.
            let table = format!("CODE_{id}_{}", s.rva);
            writeln!(src, "static {table}:&[Instruction]=&{code:?};").unwrap();
            writeln!(
                sections,
                "({id},{}..={}) if rva%4==0=>Ok({table}[((rva-{})/4) as usize]),",
                s.rva,
                s.rva + s.size - 1,
                s.rva
            )
            .unwrap();
            // Loop headers can lie inside a fall-through run. Emit an
            // additional entry there without shortening the straight path.
            let mut targets = vec![false; code.len()];
            for (idx, &i) in code.iter().enumerate() {
                if let Some(delta) = compiler::displacement(i) {
                    let dest = (idx as u64 * 4).wrapping_add(delta) / 4;
                    if dest < code.len() as u64 {
                        targets[dest as usize] = true
                    }
                }
            }
            let mut next = 0;
            for (at, target) in targets.into_iter().enumerate() {
                if at != next && !target {
                    continue;
                }
                let plan = compiler::Plan::lower(&code[at..]);
                if plan.len > 0 {
                    let rva = s.rva + 4 * at;
                    let name = format!("aot_{id}_{rva}");
                    writeln!(cases, "({id},{rva}),").unwrap();
                    aot::emit(&mut src, &plan, &name);
                    writeln!(entries, "({id},{rva})=>Some(({},{})),", plan.len, name).unwrap();
                }
                if at == next {
                    next += plan.len.max(1)
                }
            }
        }
    }
    sections.push_str("_=>Err(format!(\"no precompiled instruction at RVA {:#x}\",rva)),}}\n");
    entries.push_str("_=>None,}}\n");
    cases.push_str("];\n");
    src.push_str(&cases);
    src.push_str(&sections);
    src.push_str(&entries);
    lookup.push_str("Err(\"Compiled mode requires an exact bundled WinPad sample\".into())}\n");
    fs::write(
        PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("aot.rs"),
        src + &lookup,
    )
    .unwrap();
}
