# Executable-memory probe

One-shot device measurement behind the x64 decision: how much executable
memory the StikDebug JIT path grants, and whether that memory can still be
written and executed after the debugger detaches. It uses anonymous memory
and two-word A64 stubs only; no guest code, PE image or Windows binary is
involved.

## What it does

`winpad_jit_probe(txm, state, buffer, cap)` in `src/jit_probe.rs`:

1. For each size in 16 KiB, 256 KiB, 1 MiB, 4 MiB, 16 MiB, 64 MiB, 256 MiB
   (largest first) it maps an anonymous RW region, asks StikDebug to bless it
   when TXM is present (`mov x16, #1; brk #0xf00d`), keeps an RW alias of the
   same pages (`mach_vm_remap`), and on the non-TXM path sets the mapping to
   RX with `mprotect`.
2. On TXM it then calls the detach breakpoint (`mov x16, #0`) once.
3. For every region that was mapped it runs three checks through the RX
   address after cache maintenance (`dc cvau` on the alias, then
   `sys_icache_invalidate` on the RX address):
   - **exec**: a `movz x0, #imm; ret` block returns the expected value;
   - **rewrite**: the same word is rewritten 1,000 times with different
     immediates and called after each write;
   - **concurrent**: a worker thread calls a block while the main thread
     toggles it between two encodings 2,000 times; any other return value is
     counted as a bad read.

## Run steps

1. Build and install the ad-hoc signed IPA carrying `WinPad.entitlements`
   (`get-task-allow`), as described in `ios/README.md`. Developer Mode on.
2. Install StikDebug with the `universal.js` script available, and make sure
   no other debugger is attached.
3. Launch iwin, Runtime tab, pick **Hybrid** so the session card is shown.
   Do **not** press "Enable JIT with StikDebug" first: on TXM the probe must
   prepare its regions and detach the debugger before the 16 KiB pool is
   installed. Relaunch the app to probe a second time.
4. Press **Measure JIT memory**, allow StikDebug to open and attach
   (≤ 25 s). The monospaced report appears under the button; select it to
   copy.

## Report and the table to fill

The report line per size reads:

```
<size> KiB  map:ok  exec:ok  rewrite:<n>/1000  concurrent:ok  bad:<n>  <stage>  rx=<addr> rw=<addr>
```

`--` marks a stage that did not pass; `<stage>` names the first failure
(`mmap`, `prepare`, `remap`, `alias protect`, `mprotect`, `exec`, `rewrite`,
`concurrent`, or `unexpected debugger state`). The header line is

```
txm <0|1> state <0..3> full <sizes passing every stage>
...
footprint <before> → <after> KiB
```

Record the answer here:

| Device / iOS | TXM | Largest size fully passing | max mmap | prepare | remap | exec | rewrite 1000/1000 | concurrent bad | footprint before → after |
|---|---|---|---|---|---|---|---|---|---|
| iPad … / iOS … | | | | | | | | | |
| iPad … / iOS … | | | | | | | | | |

## Reading the result

- **≥ 32 MiB passing every stage on the TXM device** means the code-cache
  ceiling is high enough for a translating JIT: FEXCore's code buffer can be
  pointed at a pre-blessed RW alias and the pool can be sized in the tens of
  MiB. Successful concurrent reads also show that one thread may keep
  compiling while another executes previously written blocks.
- **Only small sizes pass, or a failure after detach** means the pool has to
  be fixed at session start and cannot grow without reconnecting StikDebug,
  or the JIT has to be written as an AOT-first design.
- `footprint` delta is the physical cost of the pages the probe touched (one
  page per mapped region plus the toggled block); it shows what jetsam sees
  per byte of code cache.

The host-side unit test `jit_probe::tests::small_region_can_be_written_executed_and_rewritten`
exercises the same sequence on macOS arm64 with the non-TXM path (no
prepare, no detach), so a macOS `cargo test --lib jit_probe` validates the
encoding, the two-alias write-then-execute order and the cache maintenance.
