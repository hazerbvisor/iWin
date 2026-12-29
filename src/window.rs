//! One logical popup per guest process. Guest message dispatch tail-calls
//! guest code. No OS handles or native input events cross the boundary.
//!
//! Bounded subset references:
//! https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-beginpaint
//! https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-endpaint
//! https://learn.microsoft.com/windows/win32/gdi/invalidating-and-validating-the-update-region
//! https://learn.microsoft.com/windows/win32/inputdev/wm-keydown
//! https://learn.microsoft.com/windows/win32/inputdev/wm-keyup
//! https://learn.microsoft.com/windows/win32/inputdev/wm-lbuttondown

use crate::{cpu::Cpu, memory::Memory, Res};
use std::collections::{BTreeSet, VecDeque};

const HWND: u64 = 0x200;
pub(crate) const DC: u64 = 0x201;
const WIDTH: usize = 320;
const HEIGHT: usize = 200;
const WORDS: usize = WIDTH / 64;
const MSG_SIZE: usize = 48;
const PAINTSTRUCT_SIZE: usize = 72;
const MAX_MESSAGES: usize = 64;

const QUIT: u64 = 0x12;
const PAINT: u64 = 0x0f;
const CLOSE: u64 = 0x10;
const SETFOCUS: u64 = 0x07;
const KILLFOCUS: u64 = 0x08;
const KEYDOWN: u64 = 0x100;
const KEYUP: u64 = 0x101;
const LBUTTONDOWN: u64 = 0x201;
const LBUTTONUP: u64 = 0x202;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuestInput {
    Focus(bool),
    Key { virtual_key: u8, down: bool },
    Pointer { x: u16, y: u16, down: bool },
    Close,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}
impl Rect {
    const FULL: Self = Self {
        left: 0,
        top: 0,
        right: WIDTH as i32,
        bottom: HEIGHT as i32,
    };
    const EMPTY: Self = Self {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };

    fn read(mem: &Memory, address: u64) -> Res<Self> {
        if address == 0 {
            return Ok(Self::FULL);
        }
        let raw = mem.bytes(address, 16)?;
        let at = |i| i32::from_le_bytes(raw[i..i + 4].try_into().unwrap());
        let rect = Self {
            left: at(0),
            top: at(4),
            right: at(8),
            bottom: at(12),
        };
        if rect.left > rect.right || rect.top > rect.bottom {
            return Err("inverted guest client rectangle".into());
        }
        Ok(Self {
            left: rect.left.clamp(0, WIDTH as i32),
            right: rect.right.clamp(0, WIDTH as i32),
            top: rect.top.clamp(0, HEIGHT as i32),
            bottom: rect.bottom.clamp(0, HEIGHT as i32),
        })
    }
    fn bytes(self) -> [u8; 16] {
        let mut bytes = [0; 16];
        for (offset, value) in [
            (0, self.left),
            (4, self.top),
            (8, self.right),
            (12, self.bottom),
        ] {
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        bytes
    }
    fn empty(self) -> bool {
        self.left == self.right || self.top == self.bottom
    }
}

/// Exact update-region union/subtraction, with a fixed bitmap of 320x200
/// bits. A draw is clipped to the actual invalid pixels, not merely its
/// bounding rectangle. Work and memory remain bounded for arbitrary rects.
struct Region {
    rows: Vec<[u64; WORDS]>,
    erase: bool,
}
impl Default for Region {
    fn default() -> Self {
        Self {
            rows: vec![[0; WORDS]; HEIGHT],
            erase: false,
        }
    }
}
impl Region {
    fn empty(&self) -> bool {
        self.rows
            .iter()
            .all(|row| row.iter().all(|&word| word == 0))
    }
    fn edit(&mut self, rect: Rect, add: bool, erase: bool) {
        if rect.empty() {
            return;
        }
        let left = rect.left as usize;
        let right = rect.right as usize;
        for row in &mut self.rows[rect.top as usize..rect.bottom as usize] {
            for (i, word) in row.iter_mut().enumerate() {
                let start = i * 64;
                let l = left.max(start);
                let r = right.min(start + 64);
                if l < r {
                    let width = r - l;
                    let bits = if width == 64 {
                        u64::MAX
                    } else {
                        (1u64 << width) - 1
                    };
                    let mask = bits << (l - start);
                    if add {
                        *word |= mask;
                    } else {
                        *word &= !mask;
                    }
                }
            }
        }
        // No synthetic background brush/WM_ERASEBKGND. fErase signals
        // the requested background erase, if any, for the guest to handle.
        if add && erase {
            self.erase = true;
        }
        if !add && self.empty() {
            self.erase = false;
        }
    }
    fn bounds(&self) -> Rect {
        let (mut left, mut top, mut right, mut bottom) = (WIDTH, HEIGHT, 0, 0);
        for (y, row) in self.rows.iter().enumerate() {
            for (i, &word) in row.iter().enumerate() {
                if word != 0 {
                    left = left.min(i * 64 + word.trailing_zeros() as usize);
                    right = right.max(i * 64 + 64 - word.leading_zeros() as usize);
                    top = top.min(y);
                    bottom = bottom.max(y + 1);
                }
            }
        }
        if right == 0 {
            Rect::EMPTY
        } else {
            Rect {
                left: left as i32,
                top: top as i32,
                right: right as i32,
                bottom: bottom as i32,
            }
        }
    }
    fn contains(&self, x: usize, y: usize) -> bool {
        x < WIDTH && y < HEIGHT && self.rows[y][x / 64] & (1u64 << (x % 64)) != 0
    }
}

enum Lease {
    Normal {
        hwnd: u64,
        thread: usize,
    },
    Paint {
        hwnd: u64,
        thread: usize,
        ps: u64,
        clip: Region,
    },
}

#[derive(Clone, Copy)]
struct Message {
    hwnd: u64,
    msg: u64,
    w: u64,
    l: u64,
    point: (u16, u16),
}
impl Message {
    fn new(hwnd: u64, msg: u64, w: u64, l: u64) -> Self {
        Self {
            hwnd,
            msg,
            w,
            l,
            point: (0, 0),
        }
    }
    fn bytes(self) -> [u8; MSG_SIZE] {
        // PE32+ MSG: HWND, UINT, padding, WPARAM, LPARAM, time, POINT,
        // trailing private/padding. Deterministic time/private fields zero.
        let mut bytes = [0; MSG_SIZE];
        bytes[0..8].copy_from_slice(&self.hwnd.to_le_bytes());
        bytes[8..12].copy_from_slice(&(self.msg as u32).to_le_bytes());
        bytes[16..24].copy_from_slice(&self.w.to_le_bytes());
        bytes[24..32].copy_from_slice(&self.l.to_le_bytes());
        bytes[36..40].copy_from_slice(&(self.point.0 as i32).to_le_bytes());
        bytes[40..44].copy_from_slice(&(self.point.1 as i32).to_le_bytes());
        bytes
    }
}

#[derive(Clone, Copy)]
enum Source {
    Posted,
    Paint,
    Input(GuestInput),
}

struct Delivery {
    address: u64,
    bytes: [u8; MSG_SIZE],
}

#[derive(Default)]
pub struct Window {
    class: Option<(String, u64)>,
    live: bool,
    created: bool,
    focused: bool,
    queue: VecDeque<Message>,
    input: VecDeque<GuestInput>,
    update: Region,
    lease: Option<Lease>,
    last_delivery: Option<Delivery>,
    paint_ready: bool,
}

impl Window {
    /// This is a trusted caller-supplied, bounded script, not native input
    /// automation. Reject malformed transitions before any guest code runs.
    /// A visible logical popup begins focused (without an automatic focus
    /// message); keys/buttons must be fully released before focus loss,
    /// close or script exhaustion. Close, if supplied, is final.
    pub fn with_input(input: &[GuestInput]) -> Res<Self> {
        if input.len() > MAX_MESSAGES {
            return Err("guest input script exceeds 64 events".into());
        }
        let mut focused = true;
        let mut keys = BTreeSet::new();
        let mut pointer_down = false;
        for (index, event) in input.iter().enumerate() {
            match *event {
                GuestInput::Focus(next) => {
                    if next == focused || (!next && (!keys.is_empty() || pointer_down)) {
                        return Err("invalid guest input focus transition".into());
                    }
                    focused = next;
                }
                GuestInput::Key { virtual_key, down } => {
                    if !focused
                        || !(virtual_key.is_ascii_uppercase() || virtual_key.is_ascii_digit())
                    {
                        return Err("unsupported guest key or key without focus".into());
                    }
                    if !(if down {
                        keys.insert(virtual_key)
                    } else {
                        keys.remove(&virtual_key)
                    }) {
                        return Err("unbalanced guest key transition".into());
                    }
                }
                GuestInput::Pointer { x, y, down } => {
                    if !focused
                        || x as usize >= WIDTH
                        || y as usize >= HEIGHT
                        || down == pointer_down
                    {
                        return Err("invalid guest pointer transition or coordinate".into());
                    }
                    pointer_down = down;
                }
                GuestInput::Close => {
                    if !keys.is_empty() || pointer_down || index + 1 != input.len() {
                        return Err("guest close must follow balanced input and be final".into());
                    }
                }
            }
        }
        if !keys.is_empty() || pointer_down {
            return Err("guest input must release all pressed keys/buttons".into());
        }
        Ok(Self {
            input: input.iter().copied().collect(),
            ..Self::default()
        })
    }

    pub fn valid(&self, handle: u64) -> bool {
        handle == 0 || (handle == HWND && self.live)
    }

    /// The legacy NULL DC is a bounded logical screen surface only. A
    /// paint DC cannot be released via ReleaseDC, and no thread can use
    /// another thread's lease.
    pub(crate) fn acquire_dc(&mut self, hwnd: u64, thread: usize) -> Res<u64> {
        if !self.valid(hwnd) || self.lease.is_some() {
            return Err("unsupported GetDC state or arguments".into());
        }
        self.lease = Some(Lease::Normal { hwnd, thread });
        Ok(DC)
    }

    pub(crate) fn release_dc(&mut self, hwnd: u64, dc: u64, thread: usize) -> Res<u64> {
        if dc != DC
            || !matches!(self.lease,Some(Lease::Normal{hwnd:h,thread:t}) if h==hwnd && t==thread)
        {
            return Err("unsupported ReleaseDC state or arguments".into());
        }
        self.lease = None;
        Ok(1)
    }

    pub(crate) fn can_draw(&self, dc: u64, x: u64, y: u64, thread: usize) -> bool {
        if dc != DC || x >= WIDTH as u64 || y >= HEIGHT as u64 {
            return false;
        }
        match &self.lease {
            Some(Lease::Normal { thread: t, .. }) => *t == thread,
            Some(Lease::Paint {
                thread: t, clip, ..
            }) => *t == thread && clip.contains(x as usize, y as usize),
            None => false,
        }
    }

    fn begin_paint(&mut self, hwnd: u64, ps: u64, mem: &mut Memory) -> Res<u64> {
        if !self.live || hwnd != HWND || ps % 8 != 0 || self.lease.is_some() || !self.paint_ready {
            return Err("unsupported BeginPaint state or arguments".into());
        }
        mem.validate_write(ps, PAINTSTRUCT_SIZE)?;
        let mut bytes = [0; PAINTSTRUCT_SIZE];
        bytes[0..8].copy_from_slice(&DC.to_le_bytes());
        bytes[8..12].copy_from_slice(&(self.update.erase as u32).to_le_bytes());
        bytes[12..28].copy_from_slice(&self.update.bounds().bytes());
        // Validate+fill before moving the update region into the paint DC.
        mem.put(ps, &bytes)?;
        let clip = std::mem::take(&mut self.update);
        self.lease = Some(Lease::Paint {
            hwnd,
            thread: 0,
            ps,
            clip,
        });
        self.paint_ready = false;
        Ok(DC)
    }

    fn end_paint(&mut self, hwnd: u64, ps: u64, mem: &Memory) -> Res<u64> {
        if !self.live
            || hwnd != HWND
            || !matches!(self.lease,Some(Lease::Paint{hwnd:h,thread:0,ps:p,..}) if h==hwnd && p==ps)
        {
            return Err("unsupported EndPaint state or arguments".into());
        }
        mem.bytes(ps, PAINTSTRUCT_SIZE)?;
        if mem.load(ps, 8)? != DC {
            return Err("guest PAINTSTRUCT DC changed".into());
        }
        self.lease = None;
        Ok(1)
    }

    fn input_message(&self, event: GuestInput) -> Res<Message> {
        let msg = match event {
            GuestInput::Focus(next) if next != self.focused => {
                Message::new(HWND, if next { SETFOCUS } else { KILLFOCUS }, 0, 0)
            }
            GuestInput::Key { virtual_key, down } if self.focused => {
                // Repeat count 1, no host scan code/layout, bit30+31 on key up.
                Message::new(
                    HWND,
                    if down { KEYDOWN } else { KEYUP },
                    virtual_key.into(),
                    if down { 1 } else { 0xc0000001 },
                )
            }
            GuestInput::Pointer { x, y, down } if self.focused => {
                let mut m = Message::new(
                    HWND,
                    if down { LBUTTONDOWN } else { LBUTTONUP },
                    down as u64,
                    u64::from(x) | (u64::from(y) << 16),
                );
                m.point = (x, y);
                m
            }
            GuestInput::Close => Message::new(HWND, CLOSE, 0, 0),
            _ => return Err("guest input not eligible for current focus".into()),
        };
        Ok(msg)
    }

    fn get_message(&mut self, address: u64, mem: &mut Memory) -> Res<u64> {
        if matches!(self.lease, Some(Lease::Paint { .. })) {
            return Err("GetMessageW during active BeginPaint/EndPaint transaction".into());
        }
        let (source, message) = if let Some(&m) = self.queue.front() {
            (Source::Posted, m)
        } else if self.live && self.lease.is_none() && !self.update.empty() {
            (Source::Paint, Message::new(HWND, PAINT, 0, 0))
        } else if self.live {
            let event = *self
                .input
                .front()
                .ok_or("empty queue, input wait unsupported")?;
            (Source::Input(event), self.input_message(event)?)
        } else {
            return Err("empty queue, input wait unsupported".into());
        };
        // No queue/input/paint state or outstanding identity changes until
        // the entire output MSG is known writable.
        mem.validate_write(address, MSG_SIZE)?;
        let bytes = message.bytes();
        mem.put(address, &bytes)?;
        self.last_delivery = None;
        self.paint_ready = false;
        match source {
            Source::Posted => {
                self.queue.pop_front();
            }
            Source::Input(event) => {
                self.input.pop_front();
                if let GuestInput::Focus(next) = event {
                    self.focused = next;
                }
                self.last_delivery = Some(Delivery { address, bytes });
            }
            Source::Paint => {
                self.last_delivery = Some(Delivery { address, bytes });
            }
        }
        Ok((message.msg != QUIT) as u64)
    }

    fn dispatch(&mut self, address: u64, cpu: &mut Cpu, mem: &Memory) -> Res<u64> {
        let bytes: [u8; MSG_SIZE] = mem.bytes(address, MSG_SIZE)?.try_into().unwrap();
        let msg = mem.load(address + 8, 4)?;
        if mem.load(address, 8)? != HWND {
            return Err("unsupported message".into());
        }
        let legacy = (0x8000..=0xbfff).contains(&msg);
        if !legacy {
            // A synthetic input/paint MSG must be exactly the most recent
            // dequeued message and dispatchable once only. Custom legacy
            // messages retain the prior behavior for existing fixtures.
            if !matches!(
                msg,
                PAINT | CLOSE | SETFOCUS | KILLFOCUS | KEYDOWN | KEYUP | LBUTTONDOWN | LBUTTONUP
            ) || !self
                .last_delivery
                .as_ref()
                .is_some_and(|m| m.address == address && m.bytes == bytes)
            {
                return Err("forged, stale or unsupported message".into());
            }
            self.last_delivery = None;
            if msg == PAINT {
                self.paint_ready = true;
            }
        }
        cpu.x[1] = msg;
        cpu.x[2] = mem.load(address + 16, 8)?;
        cpu.x[3] = mem.load(address + 24, 8)?;
        // LR still points to the caller of DispatchMessageW. RET from
        // the WNDPROC returns its actual LRESULT in x0 to that caller.
        cpu.pc = self.class.as_ref().ok_or("no procedure")?.1;
        Ok(HWND)
    }

    fn destroy(&mut self) -> Res<()> {
        if !self.live || self.lease.is_some() {
            return Err("unsupported DestroyWindow state or arguments".into());
        }
        self.live = false;
        self.focused = false;
        self.queue.retain(|m| m.hwnd == 0 && m.msg == QUIT);
        self.input.clear();
        self.update = Region::default();
        self.last_delivery = None;
        self.paint_ready = false;
        Ok(())
    }

    pub fn call(&mut self, api: &str, cpu: &mut Cpu, mem: &mut Memory, module: u64) -> Res<u64> {
        let [a, b, c, d, e, f, g, h, ..] = cpu.x;
        match api {
            "RegisterClassW" if self.class.is_none() => {
                mem.bytes(a, 72)?;
                let proc = mem.load(a + 8, 8)?;
                mem.fetch(proc)?;
                if mem.load(a, 4)? != 0
                    || mem.load(a + 16, 8)? != 0
                    || mem.load(a + 24, 8)? != module
                    || mem.bytes(a + 32, 32)?.iter().any(|&v| v != 0)
                {
                    return Err("unsupported WNDCLASSW fields".into());
                }
                let class = mem.wide(mem.load(a + 64, 8)?)?;
                if class.is_empty() {
                    return Err("unnamed guest class".into());
                }
                self.class = Some((class, proc));
                Ok(0xc000)
            }
            "CreateWindowExW" if !self.live && !self.created => {
                let (class, _) = self.class.as_ref().ok_or("class not registered")?;
                let sp = cpu.sp;
                mem.bytes(sp, 32)?;
                if a as u32 != 0
                    || &mem.wide(b)? != class
                    || d as u32 != 0x90000000
                    || e as u32 != 0
                    || f as u32 != 0
                    || g as u32 != 320
                    || h as u32 != 200
                    || mem.load(sp, 8)? != 0
                    || mem.load(sp + 8, 8)? != 0
                    || mem.load(sp + 16, 8)? != module
                    || mem.load(sp + 24, 8)? != 0
                {
                    return Err(
                        "only a 320x200 visible popup with no parent or menu is supported".into(),
                    );
                }
                if c != 0 {
                    mem.wide(c)?;
                }
                self.live = true;
                self.created = true;
                self.focused = true;
                // Deliberately no automatic WM_CREATE, WM_PAINT, focus,
                // or paint region. Explicit InvalidateRect starts painting.
                Ok(HWND)
            }
            "DestroyWindow" if a == HWND => {
                self.destroy()?;
                Ok(1)
            }
            "PostMessageW" if self.live && a == HWND && (0x8000..=0xbfff).contains(&(b as u32)) => {
                self.post(Message::new(a, b as u32 as u64, c, d))?;
                Ok(1)
            }
            "PostQuitMessage" => {
                self.post(Message::new(0, QUIT, a as u32 as u64, 0))?;
                Ok(0)
            }
            "GetMessageW" if b == 0 && c as u32 == 0 && d as u32 == 0 => self.get_message(a, mem),
            "DispatchMessageW" if self.live => self.dispatch(a, cpu, mem),
            "DefWindowProcW" if self.live && a == HWND => match b as u32 as u64 {
                PAINT if self.lease.is_none() => {
                    // Bounded default paint validation, no background brush.
                    self.update = Region::default();
                    self.paint_ready = false;
                    Ok(0)
                }
                CLOSE => {
                    self.destroy()?;
                    Ok(0)
                }
                SETFOCUS
                | KILLFOCUS
                | KEYDOWN
                | KEYUP
                | LBUTTONDOWN
                | LBUTTONUP
                | 0x8000..=0xbfff => Ok(0),
                _ => Err(format!("unsupported {api} state or arguments")),
            },
            "GetClientRect" if self.live && a == HWND => {
                mem.validate_write(b, 16)?;
                mem.put(b, &Rect::FULL.bytes())?;
                Ok(1)
            }
            "GetFocus" => Ok(if self.live && self.focused { HWND } else { 0 }),
            "InvalidateRect" if self.live && a == HWND => {
                let rect = Rect::read(mem, b)?;
                self.update.edit(rect, true, c as u32 != 0);
                Ok(1)
            }
            "ValidateRect" if self.live && a == HWND => {
                let rect = Rect::read(mem, b)?;
                self.update.edit(rect, false, false);
                Ok(1)
            }
            "BeginPaint" => self.begin_paint(a, b, mem),
            "EndPaint" => self.end_paint(a, b, mem),
            _ => Err(format!("unsupported {api} state or arguments")),
        }
    }

    fn post(&mut self, message: Message) -> Res<()> {
        if self.queue.len() == MAX_MESSAGES {
            return Err("message queue full".into());
        }
        self.queue.push_back(message);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pe;

    fn setup(input: &[GuestInput]) -> (Window, Cpu, Memory, u64, u64) {
        let image = pe::load(include_bytes!("../fixtures/hello.exe"), None).unwrap();
        let entry = image.entry;
        let base = image.base;
        let mut mem = Memory::new(image);
        let cpu = Cpu::new(&mut mem, 0, entry, 0).unwrap();
        let buffer = cpu.sp - 1024;
        let mut window = Window::with_input(input).unwrap();
        window.class = Some(("test".into(), entry));
        window.live = true;
        window.created = true;
        window.focused = true;
        (window, cpu, mem, buffer, base)
    }

    fn message(mem: &Memory, address: u64) -> (u64, u64, u64) {
        (
            mem.load(address + 8, 4).unwrap(),
            mem.load(address + 16, 8).unwrap(),
            mem.load(address + 24, 8).unwrap(),
        )
    }

    #[test]
    fn script_validation_focus_balance_limits() {
        assert!(Window::with_input(&[
            GuestInput::Focus(false),
            GuestInput::Focus(true),
            GuestInput::Key {
                virtual_key: b'A',
                down: true
            },
            GuestInput::Key {
                virtual_key: b'A',
                down: false
            },
            GuestInput::Pointer {
                x: 319,
                y: 199,
                down: true
            },
            GuestInput::Pointer {
                x: 319,
                y: 199,
                down: false
            },
            GuestInput::Close,
        ])
        .is_ok());
        for input in [
            vec![GuestInput::Focus(true)],
            vec![GuestInput::Key {
                virtual_key: b'a',
                down: true,
            }],
            vec![GuestInput::Key {
                virtual_key: b'A',
                down: true,
            }],
            vec![GuestInput::Key {
                virtual_key: b'A',
                down: false,
            }],
            vec![
                GuestInput::Focus(false),
                GuestInput::Key {
                    virtual_key: b'A',
                    down: true,
                },
            ],
            vec![GuestInput::Pointer {
                x: 320,
                y: 0,
                down: true,
            }],
            vec![GuestInput::Pointer {
                x: 0,
                y: 200,
                down: true,
            }],
            vec![GuestInput::Pointer {
                x: 0,
                y: 0,
                down: false,
            }],
            vec![
                GuestInput::Key {
                    virtual_key: b'A',
                    down: true,
                },
                GuestInput::Focus(false),
            ],
            vec![GuestInput::Close, GuestInput::Focus(false)],
            vec![GuestInput::Close; 65],
        ] {
            assert!(Window::with_input(&input).is_err(), "{input:?}");
        }
    }

    #[test]
    fn posting_precedes_paint_and_script_identity_is_single_use() {
        let inputs = [
            GuestInput::Focus(false),
            GuestInput::Focus(true),
            GuestInput::Key {
                virtual_key: b'7',
                down: true,
            },
            GuestInput::Key {
                virtual_key: b'7',
                down: false,
            },
            GuestInput::Pointer {
                x: 23,
                y: 111,
                down: true,
            },
            GuestInput::Pointer {
                x: 25,
                y: 112,
                down: false,
            },
            GuestInput::Close,
        ];
        let (mut w, mut cpu, mut mem, buf, _) = setup(&inputs);
        w.post(Message::new(HWND, 0x8001, 4, 5)).unwrap();
        w.update.edit(Rect::FULL, true, false);
        // Bad output cannot pop the queue or consume scripted input.
        assert!(w.get_message(cpu.pc, &mut mem).is_err());
        assert_eq!(w.queue.len(), 1);
        assert_eq!(w.input.len(), inputs.len());
        assert_eq!(w.get_message(buf, &mut mem), Ok(1));
        assert_eq!(message(&mem, buf), (0x8001, 4, 5));
        assert_eq!(w.dispatch(buf, &mut cpu, &mem), Ok(HWND));
        assert_eq!(w.get_message(buf, &mut mem), Ok(1));
        assert_eq!(message(&mem, buf), (PAINT, 0, 0));
        assert_eq!(w.dispatch(buf, &mut cpu, &mem), Ok(HWND));
        assert!(w.dispatch(buf, &mut cpu, &mem).is_err());
        let ps = buf + 128;
        assert_eq!(w.begin_paint(HWND, ps, &mut mem), Ok(DC));
        assert_eq!(w.end_paint(HWND, ps, &mem), Ok(1));

        for (expected, wparam, lparam) in [
            (KILLFOCUS, 0, 0),
            (SETFOCUS, 0, 0),
            (KEYDOWN, b'7' as u64, 1),
            (KEYUP, b'7' as u64, 0xc0000001),
            (LBUTTONDOWN, 1, 23 | (111 << 16)),
            (LBUTTONUP, 0, 25 | (112 << 16)),
            (CLOSE, 0, 0),
        ] {
            assert_eq!(w.get_message(buf, &mut mem), Ok(1));
            assert_eq!(message(&mem, buf), (expected, wparam, lparam));
            if expected == KILLFOCUS {
                assert!(!w.focused);
            }
            if expected == SETFOCUS {
                assert!(w.focused);
            }
            let copy = mem.bytes(buf, MSG_SIZE).unwrap().to_vec();
            mem.put(buf + 64, &copy).unwrap();
            assert!(w.dispatch(buf + 64, &mut cpu, &mem).is_err());
            mem.store(buf + 16, 8, wparam ^ 1).unwrap();
            assert!(w.dispatch(buf, &mut cpu, &mem).is_err());
            mem.put(buf, &copy).unwrap();
            assert_eq!(w.dispatch(buf, &mut cpu, &mem), Ok(HWND));
            assert!(w.dispatch(buf, &mut cpu, &mem).is_err());
        }
        assert!(w
            .get_message(buf, &mut mem)
            .unwrap_err()
            .contains("empty queue"));
    }

    #[test]
    fn paint_region_clipping_subtraction_and_transaction_identity() {
        let (mut w, mut cpu, mut mem, buf, module) = setup(&[]);
        // Two disjoint rectangles with a validated hole in the first.
        let r1 = Rect {
            left: -2,
            top: 1,
            right: 5,
            bottom: 5,
        };
        let r2 = Rect {
            left: 10,
            top: 1,
            right: 15,
            bottom: 5,
        };
        let hole = Rect {
            left: 1,
            top: 2,
            right: 3,
            bottom: 4,
        };
        let rptr = buf + 80;
        cpu.x[0] = HWND;
        cpu.x[1] = rptr;
        cpu.x[2] = 1;
        mem.put(rptr, &r1.bytes()).unwrap();
        assert_eq!(w.call("InvalidateRect", &mut cpu, &mut mem, module), Ok(1));
        cpu.x[2] = 0;
        mem.put(rptr, &r2.bytes()).unwrap();
        assert_eq!(w.call("InvalidateRect", &mut cpu, &mut mem, module), Ok(1));
        mem.put(rptr, &hole.bytes()).unwrap();
        assert_eq!(w.call("ValidateRect", &mut cpu, &mut mem, module), Ok(1));
        assert_eq!(
            w.update.bounds(),
            Rect {
                left: 0,
                top: 1,
                right: 15,
                bottom: 5
            }
        );
        assert!(w.update.erase);
        assert_eq!(w.get_message(buf, &mut mem), Ok(1));
        assert_eq!(w.dispatch(buf, &mut cpu, &mem), Ok(HWND));
        // Failed BeginPaint leaves pending region ready and intact.
        assert!(w.begin_paint(HWND, cpu.pc, &mut mem).is_err());
        assert!(!w.update.empty());
        let ps = buf + 128;
        assert_eq!(w.begin_paint(HWND, ps, &mut mem), Ok(DC));
        assert_eq!(mem.load(ps, 8), Ok(DC));
        assert_eq!(mem.load(ps + 8, 4), Ok(1));
        assert_eq!(
            mem.bytes(ps + 12, 16).unwrap(),
            Rect {
                left: 0,
                top: 1,
                right: 15,
                bottom: 5
            }
            .bytes()
        );
        assert!(w.update.empty());
        assert!(w.can_draw(DC, 0, 1, 0));
        assert!(w.can_draw(DC, 14, 4, 0));
        assert!(!w.can_draw(DC, 2, 3, 0));
        assert!(!w.can_draw(DC, 7, 2, 0));
        assert!(!w.can_draw(DC, 14, 4, 1));
        assert!(w.release_dc(HWND, DC, 0).is_err());
        assert!(w.destroy().is_err());
        assert!(w.end_paint(HWND, ps + 8, &mem).is_err());
        mem.store(ps, 8, 0).unwrap();
        assert!(w.end_paint(HWND, ps, &mem).is_err());
        mem.store(ps, 8, DC).unwrap();
        // New invalidation during paint must survive EndPaint.
        w.update.edit(
            Rect {
                left: 20,
                top: 20,
                right: 21,
                bottom: 21,
            },
            true,
            false,
        );
        assert_eq!(w.end_paint(HWND, ps, &mem), Ok(1));
        assert!(w.end_paint(HWND, ps, &mem).is_err());
        assert_eq!(w.get_message(buf, &mut mem), Ok(1));
        assert_eq!(message(&mem, buf).0, PAINT);
    }

    #[test]
    fn legacy_dc_and_destroy_discard_stale_events_but_keep_quit() {
        let (mut w, mut cpu, mut mem, buf, module) =
            setup(&[GuestInput::Focus(false), GuestInput::Close]);
        cpu.x[0] = HWND;
        assert_eq!(w.call("GetFocus", &mut cpu, &mut mem, module), Ok(HWND));
        cpu.x[1] = buf + 80;
        assert_eq!(w.call("GetClientRect", &mut cpu, &mut mem, module), Ok(1));
        assert_eq!(mem.bytes(buf + 80, 16).unwrap(), Rect::FULL.bytes());

        assert_eq!(w.acquire_dc(HWND, 1), Ok(DC));
        assert!(w.can_draw(DC, 319, 199, 1));
        assert!(!w.can_draw(DC, 320, 199, 1));
        assert!(!w.can_draw(DC, 319, 199, 0));
        assert!(w.release_dc(HWND, DC, 0).is_err());
        assert!(w.release_dc(0, DC, 1).is_err());
        assert!(w.destroy().is_err());
        assert_eq!(w.release_dc(HWND, DC, 1), Ok(1));
        w.post(Message::new(HWND, 0x8000, 0, 0)).unwrap();
        w.post(Message::new(0, QUIT, 37, 0)).unwrap();
        w.update.edit(Rect::FULL, true, false);
        w.destroy().unwrap();
        assert!(w.input.is_empty());
        assert!(w.update.empty());
        assert!(w
            .call("CreateWindowExW", &mut cpu, &mut mem, module)
            .is_err());
        assert!(w
            .call("DispatchMessageW", &mut cpu, &mut mem, module)
            .is_err());
        assert_eq!(w.get_message(buf, &mut mem), Ok(0));
        assert_eq!(message(&mem, buf), (QUIT, 37, 0));
        assert!(w.get_message(buf, &mut mem).is_err());

        // Legacy screen DC remains bounded and is not a host display handle.
        assert_eq!(w.acquire_dc(0, 0), Ok(DC));
        assert!(w.can_draw(DC, 0, 0, 0));
        assert_eq!(w.release_dc(0, DC, 0), Ok(1));
    }
}
