//! End-to-end cold launches. Each sample creates and drops its own guest
//! process, including any LLVM engine. Only in-process loop hits reuse code.
use std::time::Instant;
use winpad::{run_with, Backend};

fn main() {
    let count: usize = std::env::args()
        .nth(1)
        .map(|s| s.parse().expect("positive repetition count"))
        .unwrap_or(7);
    assert!(count > 0);
    println!(
        "{} {} | median of {count} launches",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    println!(
        "program backend wall_ms compile_ms steps_per_s aot_insns jit_insns interpreted cache_hits"
    );
    for (name, exe) in [
        ("hello", include_bytes!("../fixtures/hello.exe").as_slice()),
        ("services", include_bytes!("../fixtures/services.exe")),
        ("draw", include_bytes!("../fixtures/draw.exe")),
    ] {
        let reference = run_with(exe, Backend::Interpreter).unwrap();
        for mode in [
            Backend::Interpreter,
            Backend::Aot,
            #[cfg(native_jit)]
            Backend::Jit,
            #[cfg(native_jit)]
            Backend::Hybrid,
        ] {
            let mut runs = Vec::new();
            for _ in 0..count {
                let start = Instant::now();
                let result = run_with(exe, mode).unwrap();
                let elapsed = start.elapsed();
                assert_eq!(reference.exit, result.exit);
                assert_eq!(reference.steps, result.steps);
                assert_eq!(reference.calls, result.calls);
                assert_eq!(reference.output, result.output);
                assert_eq!(reference.frame, result.frame);
                runs.push((elapsed, result.native));
            }
            runs.sort_by_key(|r| r.0);
            let (wall, n) = runs[count / 2];
            let seconds = wall.as_secs_f64();
            let fallback = if mode == Backend::Interpreter {
                "-".into()
            } else {
                n.interpreted.to_string()
            };
            println!(
                "{name} {mode:?} {:.3} {:.3} {:.0} {} {} {fallback} {}",
                seconds * 1000.,
                n.compile_time.as_secs_f64() * 1000.,
                reference.steps as f64 / seconds,
                n.aot_steps,
                n.jit_steps,
                n.cache_hits
            );
        }
    }
    #[cfg(not(native_jit))]
    println!("JIT unavailable in this build");
}
