//! Linux x86-64 research backend for *bundled* test programs only.
//! LLVM receives fixed arithmetic templates, no memory access, control flow,
//! symbol lookup from guest strings or pointers to guest/host state.
use crate::{
    cpu::Cpu,
    ir::{decode, Instruction, Op},
    Res,
};
use std::{
    collections::BTreeMap,
    ffi::{c_char, c_void, CStr, CString},
    ptr,
    sync::Once,
};

type Handle = *mut c_void;
type Arithmetic = unsafe extern "C" fn(u64, u64, u64) -> u64;
#[link(name = "LLVM-19")]
extern "C" {
    fn LLVMLinkInMCJIT();
    fn LLVMInitializeX86TargetInfo();
    fn LLVMInitializeX86Target();
    fn LLVMInitializeX86TargetMC();
    fn LLVMInitializeX86AsmPrinter();
    fn LLVMContextCreate() -> Handle;
    fn LLVMContextDispose(context: Handle);
    fn LLVMCreateMemoryBufferWithMemoryRangeCopy(
        data: *const c_char,
        len: usize,
        name: *const c_char,
    ) -> Handle;
    fn LLVMParseIRInContext(
        context: Handle,
        buffer: Handle,
        module: *mut Handle,
        err: *mut *mut c_char,
    ) -> i32;
    fn LLVMCreateJITCompilerForModule(
        engine: *mut Handle,
        module: Handle,
        level: u32,
        err: *mut *mut c_char,
    ) -> i32;
    fn LLVMGetFunctionAddress(engine: Handle, name: *const c_char) -> u64;
    fn LLVMDisposeMessage(err: *mut c_char);
    fn LLVMDisposeExecutionEngine(engine: Handle);
}
struct Module {
    context: Handle,
    engine: Handle,
}
impl Drop for Module {
    fn drop(&mut self) {
        unsafe {
            if !self.engine.is_null() {
                LLVMDisposeExecutionEngine(self.engine)
            }
            if !self.context.is_null() {
                LLVMContextDispose(self.context)
            }
        }
    }
}

fn lower(i: Instruction) -> Option<String> {
    let raw = i.raw;
    if i.rd == 31 {
        return None;
    }
    let body = match i.op {
        Op::Multiply => {
            let op = if raw & (1 << 15) == 0 { "add" } else { "sub" };
            format!("%prod = mul i64 %a, %b\n%v = {op} i64 %c, %prod")
        }
        Op::AddSub if raw & (1 << 29) == 0 => {
            let op = if raw & (1 << 30) == 0 { "add" } else { "sub" };
            if raw & (1 << 28) != 0 {
                let imm = ((raw >> 10) & 4095) << if raw & (1 << 22) != 0 { 12 } else { 0 };
                format!("%v = {op} i64 %a, {imm}")
            } else if raw & (3 << 22) == 0 && ((raw >> 10) & 63) < i.width {
                let n = (raw >> 10) & 63;
                format!("%shift = shl i64 %b, {n}\n%v = {op} i64 %a, %shift")
            } else {
                return None;
            }
        }
        _ => return None,
    };
    let mask = if i.width == 32 {
        u32::MAX as u64
    } else {
        u64::MAX
    };
    Some(format!("define i64 @wp_{raw}(i64 %a, i64 %b, i64 %c) {{\n{body}\n%r = and i64 %v, {mask}\nret i64 %r\n}}\n"))
}

pub struct Jit {
    _module: Module,
    funcs: BTreeMap<u32, Arithmetic>,
    pub count: u64,
}
impl Jit {
    pub fn new(words: impl IntoIterator<Item = u32>) -> Res<Self> {
        let mut definitions = BTreeMap::new();
        for word in words {
            if let Some(body) = lower(decode(word)) {
                definitions.insert(word, body);
            }
        }
        if definitions.is_empty() {
            return Err("no eligible arithmetic instructions".into());
        }
        let text = definitions.values().cloned().collect::<String>();
        static INIT: Once = Once::new();
        INIT.call_once(|| unsafe {
            LLVMLinkInMCJIT();
            LLVMInitializeX86TargetInfo();
            LLVMInitializeX86Target();
            LLVMInitializeX86TargetMC();
            LLVMInitializeX86AsmPrinter();
        });
        // LLVM's parser consumes the buffer, and the engine takes the module.
        // Its context must stay live until the engine has been disposed.
        unsafe {
            let mut module = Module {
                context: LLVMContextCreate(),
                engine: ptr::null_mut(),
            };
            let buf = LLVMCreateMemoryBufferWithMemoryRangeCopy(
                text.as_ptr().cast(),
                text.len(),
                c"winpad".as_ptr(),
            );
            let mut ir = ptr::null_mut();
            let mut err = ptr::null_mut();
            if LLVMParseIRInContext(module.context, buf, &mut ir, &mut err) != 0
                || LLVMCreateJITCompilerForModule(&mut module.engine, ir, 2, &mut err) != 0
            {
                if err.is_null() {
                    return Err("LLVM compilation failed".into());
                }
                let message = CStr::from_ptr(err).to_string_lossy().into_owned();
                LLVMDisposeMessage(err);
                return Err(message);
            }
            let mut funcs = BTreeMap::new();
            for raw in definitions.keys() {
                let name = CString::new(format!("wp_{raw}")).unwrap();
                let address = LLVMGetFunctionAddress(module.engine, name.as_ptr());
                if address == 0 {
                    return Err("LLVM could not resolve arithmetic function".into());
                }
                // All definitions above have precisely this scalar C ABI.
                funcs.insert(*raw, std::mem::transmute::<u64, Arithmetic>(address));
            }
            Ok(Self {
                _module: module,
                funcs,
                count: 0,
            })
        }
    }
    pub fn try_step(&mut self, cpu: &mut Cpu, i: Instruction) -> bool {
        let Some(f) = self.funcs.get(&i.raw) else {
            return false;
        };
        let r = |index: usize| cpu.x.get(index).copied().unwrap_or(0);
        let lhs = if i.op == Op::AddSub && i.raw & (1 << 28) != 0 && i.rn == 31 {
            cpu.sp
        } else {
            r(i.rn)
        };
        let result = unsafe { f(lhs, r(i.rm), r(((i.raw >> 10) & 31) as usize)) };
        cpu.x[i.rd] = result;
        cpu.pc = cpu.pc.wrapping_add(4);
        self.count += 1;
        true
    }
}
