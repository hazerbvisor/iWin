//! Opt-in Linux LLVM 19 ORC backend. One LLJIT owns all code for one
//! process. Generated code can address only fixed, compiler-selected slots
//! in the integer register bank and the six-word control snapshot.
use crate::{
    compiler::{
        Bin::*,
        Plan,
        Value::{self, *},
        SP, V,
    },
    cpu::Cpu,
    Res,
};
use std::{
    ffi::{c_char, c_void, CStr, CString},
    fmt::Write,
    ptr,
    sync::Once,
};

type Handle = *mut c_void;
type Function = unsafe extern "C" fn(*mut u64, *mut u64);
#[link(name = "LLVM-19")]
extern "C" {
    #[cfg(target_arch = "x86_64")]
    fn LLVMInitializeX86TargetInfo();
    #[cfg(target_arch = "x86_64")]
    fn LLVMInitializeX86Target();
    #[cfg(target_arch = "x86_64")]
    fn LLVMInitializeX86TargetMC();
    #[cfg(target_arch = "x86_64")]
    fn LLVMInitializeX86AsmPrinter();
    #[cfg(target_arch = "aarch64")]
    fn LLVMInitializeAArch64TargetInfo();
    #[cfg(target_arch = "aarch64")]
    fn LLVMInitializeAArch64Target();
    #[cfg(target_arch = "aarch64")]
    fn LLVMInitializeAArch64TargetMC();
    #[cfg(target_arch = "aarch64")]
    fn LLVMInitializeAArch64AsmPrinter();
    fn LLVMOrcCreateLLJIT(out: *mut Handle, builder: Handle) -> Handle;
    fn LLVMOrcDisposeLLJIT(jit: Handle) -> Handle;
    fn LLVMOrcLLJITGetMainJITDylib(jit: Handle) -> Handle;
    fn LLVMOrcCreateNewThreadSafeContext() -> Handle;
    fn LLVMOrcThreadSafeContextGetContext(ctx: Handle) -> Handle;
    fn LLVMOrcDisposeThreadSafeContext(ctx: Handle);
    fn LLVMOrcCreateNewThreadSafeModule(module: Handle, ctx: Handle) -> Handle;
    fn LLVMOrcLLJITAddLLVMIRModule(jit: Handle, dylib: Handle, module: Handle) -> Handle;
    fn LLVMOrcLLJITLookup(jit: Handle, address: *mut u64, name: *const c_char) -> Handle;
    fn LLVMCreateMemoryBufferWithMemoryRangeCopy(
        data: *const c_char,
        len: usize,
        name: *const c_char,
    ) -> Handle;
    fn LLVMParseIRInContext(
        ctx: Handle,
        buffer: Handle,
        module: *mut Handle,
        err: *mut *mut c_char,
    ) -> i32;
    fn LLVMDisposeMessage(err: *mut c_char);
    fn LLVMGetErrorMessage(err: Handle) -> *mut c_char;
    fn LLVMDisposeErrorMessage(err: *mut c_char);
}

fn check(error: Handle) -> Res<()> {
    if error.is_null() {
        return Ok(());
    }
    unsafe {
        let ptr = LLVMGetErrorMessage(error);
        let msg = CStr::from_ptr(ptr).to_string_lossy().into_owned();
        LLVMDisposeErrorMessage(ptr);
        Err(format!("JIT unavailable: {msg}"))
    }
}

fn emit(plan: &Plan, name: &str) -> String {
    let mut out = format!("define void @{name}(ptr noalias %x, ptr noalias %ctrl) {{\n");
    let mut loaded = [false; V + 1];
    let address = |out: &mut String, i: usize| {
        let (base, idx) = if i < SP { ("x", i) } else { ("ctrl", i - SP) };
        writeln!(out, "%p{i} = getelementptr i64, ptr %{base}, i64 {idx}").unwrap();
    };
    let value = |out: &mut String, loaded: &mut [bool], v: Value| match v {
        Imm(x) => x.to_string(),
        Temp(k) => format!("%t{k}"),
        Input(i) => {
            if !loaded[i] {
                address(out, i);
                loaded[i] = true;
                writeln!(out, "%r{i} = load i64, ptr %p{i}").unwrap();
            }
            format!("%r{i}")
        }
    };
    let live = plan.live();
    for (k, &(op, a, b)) in plan.nodes.iter().enumerate() {
        if !live[k] {
            continue;
        }
        let a = value(&mut out, &mut loaded, a);
        let b = value(&mut out, &mut loaded, b);
        let inst = match op {
            Add => "add",
            Sub => "sub",
            Mul => "mul",
            And => "and",
            Or => "or",
            Xor => "xor",
            Shl => "shl",
            Shr => "lshr",
            Eq => "icmp eq",
            Lt => "icmp ult",
        };
        if matches!(op, Eq | Lt) {
            writeln!(
                out,
                "%c{k} = {inst} i64 {a}, {b}\n%t{k} = zext i1 %c{k} to i64"
            )
            .unwrap();
        } else {
            writeln!(out, "%t{k} = {inst} i64 {a}, {b}").unwrap();
        }
    }
    // Materialize all copy sources before committing any destination.
    let mut stores = Vec::new();
    for (i, &v) in plan.regs.iter().enumerate() {
        if v != Input(i) {
            stores.push((i, value(&mut out, &mut loaded, v)));
        }
    }
    for (i, src) in stores {
        if !loaded[i] {
            address(&mut out, i)
        }
        writeln!(out, "store i64 {src}, ptr %p{i}").unwrap();
    }
    out + "ret void\n}\n"
}

pub struct Jit {
    engine: Handle,
    functions: Vec<Function>,
}
impl Drop for Jit {
    fn drop(&mut self) {
        unsafe {
            let _ = check(LLVMOrcDisposeLLJIT(self.engine));
        }
    }
}
impl Jit {
    pub fn new() -> Res<Self> {
        static INIT: Once = Once::new();
        INIT.call_once(|| unsafe {
            #[cfg(target_arch = "x86_64")]
            {
                LLVMInitializeX86TargetInfo();
                LLVMInitializeX86Target();
                LLVMInitializeX86TargetMC();
                LLVMInitializeX86AsmPrinter();
            }
            #[cfg(target_arch = "aarch64")]
            {
                LLVMInitializeAArch64TargetInfo();
                LLVMInitializeAArch64Target();
                LLVMInitializeAArch64TargetMC();
                LLVMInitializeAArch64AsmPrinter();
            }
        });
        let mut engine = ptr::null_mut();
        unsafe { check(LLVMOrcCreateLLJIT(&mut engine, ptr::null_mut()))? }
        Ok(Self {
            engine,
            functions: Vec::new(),
        })
    }

    pub fn compile(&mut self, plan: &Plan) -> Res<usize> {
        let id = self.functions.len();
        let name = format!("wp_{id}");
        let text = emit(plan, &name);
        let name = CString::new(name).unwrap();
        unsafe {
            let ctx = LLVMOrcCreateNewThreadSafeContext();
            let buf = LLVMCreateMemoryBufferWithMemoryRangeCopy(
                text.as_ptr().cast(),
                text.len(),
                name.as_ptr(),
            );
            let mut ir = ptr::null_mut();
            let mut err = ptr::null_mut();
            // Parsing consumes buf. Wrapping the module shares ownership
            // of ctx, and AddLLVMIRModule consumes the wrapper on all paths.
            if LLVMParseIRInContext(
                LLVMOrcThreadSafeContextGetContext(ctx),
                buf,
                &mut ir,
                &mut err,
            ) != 0
            {
                LLVMOrcDisposeThreadSafeContext(ctx);
                let msg = CStr::from_ptr(err).to_string_lossy().into_owned();
                LLVMDisposeMessage(err);
                return Err(format!("JIT IR error: {msg}"));
            }
            let module = LLVMOrcCreateNewThreadSafeModule(ir, ctx);
            LLVMOrcDisposeThreadSafeContext(ctx);
            let dylib = LLVMOrcLLJITGetMainJITDylib(self.engine);
            check(LLVMOrcLLJITAddLLVMIRModule(self.engine, dylib, module))?;
            let mut address = 0;
            check(LLVMOrcLLJITLookup(self.engine, &mut address, name.as_ptr()))?;
            if address == 0 {
                return Err("JIT unavailable: missing block".into());
            }
            // The only symbol looked up is our own definition, with the
            // exact C ABI above. No pointer outlives this engine.
            self.functions
                .push(std::mem::transmute::<u64, Function>(address));
        }
        Ok(id)
    }

    pub fn run(&self, id: usize, cpu: &mut Cpu) {
        let mut ctrl = [
            cpu.sp,
            cpu.pc,
            cpu.n as u64,
            cpu.z as u64,
            cpu.c as u64,
            cpu.v as u64,
        ];
        unsafe { self.functions[id](cpu.x.as_mut_ptr(), ctrl.as_mut_ptr()) }
        cpu.sp = ctrl[0];
        cpu.pc = ctrl[1];
        cpu.n = ctrl[2] != 0;
        cpu.z = ctrl[3] != 0;
        cpu.c = ctrl[4] != 0;
        cpu.v = ctrl[5] != 0;
    }
}
