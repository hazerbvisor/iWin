use std::{env, fs::File, io::Read, path::Path, process::ExitCode};
fn read_regular(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    let kind = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !kind.file_type().is_file() || kind.len() > limit {
        return Err(format!(
            "expected regular file no larger than {limit} bytes: {}",
            path.display()
        ));
    }
    let mut data = Vec::new();
    File::open(path)
        .map_err(|e| e.to_string())?
        .take(limit + 1)
        .read_to_end(&mut data)
        .map_err(|e| e.to_string())?;
    if data.len() as u64 > limit {
        return Err("file exceeds size limit".into());
    }
    Ok(data)
}
fn main() -> ExitCode {
    match cli() {
        Ok(code) => ExitCode::from(code.min(255) as u8),
        Err(err) => {
            eprintln!("WinPad: {err}");
            ExitCode::FAILURE
        }
    }
}
fn cli() -> Result<u32, String> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let usage =
        "usage: winpad arm64-compile-report | winpad dvrt-selftest | winpad run|aot|block|jit|hybrid FILE.exe [FRAME.bgra] | winpad link|link-aot|link-block|link-jit|link-hybrid FILE.exe [SCHEMA] | winpad inventory|inventory-needs|inventory-eager|inventory-needs-eager FILE.exe [SCHEMA] | winpad input-demo|input-demo-aot|input-demo-block|input-demo-jit A|B X Y [FRAME.bgra] | winpad inspect FILE.exe | winpad media FILE | winpad iso-extents ISO | winpad unwrap ISO OUTPUT";
    if args
        .first()
        .is_some_and(|arg| arg == "arm64-compile-report")
    {
        if args.len() != 1 {
            return Err("arm64-compile-report accepts no input files or extra arguments".into());
        }
        use winpad::arm64_compile::{compile_sample, Sample};
        println!("ARM64 arithmetic compiler (compile-only; no native execution)");
        for sample in [Sample::Hello, Sample::Services, Sample::Draw] {
            let report = compile_sample(sample)?;
            println!(
                "{sample:?}: {} of {} instruction words lowered",
                report.sites.len(),
                report.instructions_scanned
            );
        }
        return Ok(0);
    }
    if args.first().is_some_and(|arg| arg == "dvrt-selftest") {
        if args.len() != 1 {
            return Err("dvrt-selftest accepts no input files or extra arguments".into());
        }
        println!("{}", winpad::dvrt_selftest()?);
        return Ok(0);
    }
    if let Some(mode @ ("input-demo" | "input-demo-aot" | "input-demo-block" | "input-demo-jit")) =
        args.first().and_then(|v| v.to_str())
    {
        if !(4..=5).contains(&args.len()) {
            return Err(usage.into());
        }
        let key = match args[1].to_str() {
            Some("A") => b'A',
            Some("B") => b'B',
            _ => return Err("input demo requires key A or B".into()),
        };
        let number = |index: usize| {
            args[index]
                .to_str()
                .and_then(|v| v.parse::<u16>().ok())
                .ok_or("invalid input demo coordinate")
        };
        let backend = match mode {
            "input-demo-aot" => winpad::Backend::Aot,
            "input-demo-block" => winpad::Backend::Block,
            "input-demo-jit" => winpad::Backend::Jit,
            _ => winpad::Backend::Interpreter,
        };
        let out = winpad::run_input_sample(backend, key, number(2)?, number(3)?)?;
        println!("{}", out.report());
        if let Some(dest) = args.get(4) {
            use std::io::Write;
            let frame = out.frame.ok_or("guest input produced no frame")?;
            File::create_new(dest)
                .and_then(|mut f| f.write_all(&frame))
                .map_err(|e| e.to_string())?;
        }
        return Ok(out.exit);
    }
    if args.len() < 2 || args.len() > 3 {
        return Err(usage.into());
    }
    let path = Path::new(&args[1]);
    if args[0] == "unwrap" && args.len() == 3 {
        println!("{}", winpad::media::unwrap_iso(path, Path::new(&args[2]))?);
        return Ok(0);
    }
    if args[0] == "iso-extents" && args.len() == 2 {
        print!("{}", winpad::media::iso_extents(path)?);
        return Ok(0);
    }
    if args[0] == "media" && args.len() == 2 {
        println!("{}", winpad::media::inspect(path)?);
        return Ok(0);
    }
    let bytes = read_regular(path, 32 << 20)?;
    match args[0].to_str() {
        Some(
            cmd @ ("link"
            | "link-aot"
            | "link-block"
            | "link-jit"
            | "link-hybrid"
            | "inventory"
            | "inventory-needs"
            | "inventory-eager"
            | "inventory-needs-eager"),
        ) => {
            let dir = path.parent().ok_or("missing executable parent")?;
            let automatic = dir.join("apisetschema.dll");
            let selected = match args.get(2) {
                Some(s) => Some(Path::new(s)),
                None => match automatic.symlink_metadata() {
                    Ok(_) => Some(automatic.as_path()),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                    Err(e) => return Err(e.to_string()),
                },
            };
            let schema = selected
                .map(|p| winpad::apiset::Schema::parse(&read_regular(p, 64 << 20)?))
                .transpose()?;
            let name = path
                .file_name()
                .and_then(|p| p.to_str())
                .ok_or("expected ASCII guest filename")?;
            if cmd.starts_with("inventory") {
                let scope = if cmd.ends_with("-eager") {
                    winpad::inventory::Scope::Eager
                } else {
                    winpad::inventory::Scope::All
                };
                let inventory = winpad::inventory::inventory_in_scope(
                    &bytes,
                    name,
                    schema.as_ref(),
                    scope,
                    |dll| read_regular(&dir.join(dll), 32 << 20),
                )?;
                if cmd.starts_with("inventory-needs") {
                    let names: std::collections::BTreeSet<_> = inventory
                        .edges
                        .iter()
                        .filter(|e| e.resolution == winpad::inventory::Resolution::MissingModule)
                        .filter_map(|e| e.resolved_module.as_ref())
                        .collect();
                    for name in names {
                        println!("{name}");
                    }
                    return Ok(0);
                }
                print!("{}", inventory.report());
                return Ok(if inventory.complete() { 0 } else { 2 });
            }
            let backend = match cmd {
                "link-aot" => winpad::Backend::Aot,
                "link-block" => winpad::Backend::Block,
                "link-hybrid" => winpad::Backend::Hybrid,
                "link-jit" => winpad::Backend::Jit,
                _ => winpad::Backend::Interpreter,
            };
            let result = winpad::run_linked_with(&bytes, name, schema.as_ref(), backend, |dll| {
                read_regular(&dir.join(dll), 32 << 20)
            })?;
            print!("{}", result.report());
            Ok(result.exit)
        }
        Some("inspect") if args.len() == 2 => {
            let info = winpad::pe::metadata(&bytes)?;
            println!(
                "PE32+ {} machine {:#x}",
                if info.dll { "DLL" } else { "EXE" },
                info.machine
            );
            if info.process_attach {
                println!("requires process-attach initializer");
            }
            for imp in info.imports {
                println!("{}!{} @ {:#x}", imp.dll, imp.name, imp.iat);
            }
            for (name, target) in info.exports {
                println!("export {name}: {target:?}");
            }
            if let Some(unwind) = &info.unwind_summary {
                println!("metadata: {unwind}");
            }
            if let Some(delay) = &info.delay_layout {
                println!("metadata: {}", delay.report_line());
            }
            if let Some(config) = &info.load_config {
                for line in config.report_lines() {
                    println!("metadata: {line}");
                }
            }
            for reason in info.unsupported {
                println!("unsupported: {reason}");
            }
            Ok(0)
        }
        Some(mode @ ("run" | "aot" | "block" | "jit" | "hybrid")) => {
            let backend = match mode {
                "aot" => winpad::Backend::Aot,
                "block" => winpad::Backend::Block,
                "hybrid" => winpad::Backend::Hybrid,
                "jit" => winpad::Backend::Jit,
                _ => winpad::Backend::Interpreter,
            };
            let out = winpad::run_with(&bytes, backend)?;
            println!("{}", out.report());
            if let Some(dest) = args.get(2) {
                use std::io::Write;
                let frame = out.frame.ok_or("guest produced no frame")?;
                File::create_new(dest)
                    .and_then(|mut f| f.write_all(&frame))
                    .map_err(|e| e.to_string())?;
            }
            Ok(out.exit)
        }
        _ => Err(usage.into()),
    }
}
