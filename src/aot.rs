//! Build-host emitter. rustc compiles these functions into the target archive.
use crate::compiler::{
    Bin::*,
    Plan,
    Value::{self, *},
    C, N, PC, SP, V, Z,
};
use std::fmt::Write;

fn slot(i: usize) -> String {
    match i {
        SP => "cpu.sp".into(),
        PC => "cpu.pc".into(),
        N => "cpu.n".into(),
        Z => "cpu.z".into(),
        C => "cpu.c".into(),
        V => "cpu.v".into(),
        _ => format!("cpu.x[{i}]"),
    }
}
fn expr(v: Value) -> String {
    match v {
        Input(i) if i >= N => format!("({} as u64)", slot(i)),
        Input(i) => slot(i),
        Imm(v) => format!("{v}u64"),
        Temp(i) => format!("t{i}"),
    }
}

pub fn emit(out: &mut String, plan: &Plan, name: &str) {
    writeln!(out, "#[allow(unused_parens)] fn {name}(cpu:&mut Cpu){{").unwrap();
    let live = plan.live();
    for (i, &(op, a, b)) in plan.nodes.iter().enumerate() {
        if !live[i] {
            continue;
        }
        let (a, b) = (expr(a), expr(b));
        let rhs = match op {
            Add => format!("{a}.wrapping_add({b})"),
            Sub => format!("{a}.wrapping_sub({b})"),
            Mul => format!("{a}.wrapping_mul({b})"),
            Or => format!("{a}|{b}"),
            And => format!("{a}&{b}"),
            Xor => format!("{a}^{b}"),
            Shl => format!("{a}<<{b}"),
            Shr => format!("{a}>>{b}"),
            Eq => format!("({a}=={b}) as u64"),
            Lt => format!("({a}<{b}) as u64"),
        };
        writeln!(out, "let t{i}={rhs};").unwrap();
    }
    // Snapshot even copies such as BLR X30 before any writes.
    for (i, &v) in plan.regs.iter().enumerate() {
        if v != Input(i) {
            writeln!(out, "let r{i}={};", expr(v)).unwrap()
        }
    }
    for (i, &v) in plan.regs.iter().enumerate() {
        if v != Input(i) {
            writeln!(out, "{}=r{i}{};", slot(i), if i >= N { "!=0" } else { "" }).unwrap()
        }
    }
    out.push_str("}\n");
}
