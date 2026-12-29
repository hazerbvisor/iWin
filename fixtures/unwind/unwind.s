// Original ARM64 PE test. Unwind metadata describes real canonical frames;
// this fixture tests read-only backtrace capture, not exception transfer.
        .text
        .globl start
        .p2align 2
        .seh_proc start
start:
        stp x29, x30, [sp, #-16]!
        .seh_save_fplr_x 16
        mov x29, sp
        .seh_set_fp
        .seh_endprologue
        bl middle
start_return:
        .seh_startepilogue
        ldp x29, x30, [sp], #16
        .seh_save_fplr_x 16
        .seh_endepilogue
        ret
        .seh_endproc

        .p2align 2
        .seh_proc middle
middle:
        stp x29, x30, [sp, #-32]!
        .seh_save_fplr_x 32
        mov x29, sp
        .seh_set_fp
        .seh_endprologue
        bl inner
middle_return:
        .seh_startepilogue
        ldp x29, x30, [sp], #32
        .seh_save_fplr_x 32
        .seh_endepilogue
        ret
        .seh_endproc

        .macro CAPTURE skip, count, buffer
        mov w0, #\skip
        mov w1, #\count
        adrp x2, \buffer
        add x2, x2, :lo12:\buffer
        mov x3, xzr
        adrp x8, __imp_RtlCaptureStackBackTrace
        ldr x8, [x8, :lo12:__imp_RtlCaptureStackBackTrace]
        blr x8
        .endm
        .macro BUFFER buffer
        adrp x9, \buffer
        add x9, x9, :lo12:\buffer
        .endm
        .macro EQUAL offset, label, fail
        ldr x10, [x9, #\offset]
        adr x11, \label
        cmp x10, x11
        b.ne \fail
        .endm
        .macro SENTINEL offset, fail
        ldr x10, [x9, #\offset]
        cmp x10, #0x777
        b.ne \fail
        .endm

        .p2align 2
        .seh_proc inner
inner:
        stp x29, x30, [sp, #-64]!
        .seh_save_fplr_x 64
        mov x29, sp
        .seh_set_fp
        .seh_endprologue

#ifdef BAD_HASH
        // The optional hash output is unsupported in the bounded profile.
        // Even a valid writable original guest hash word must fail closed.
        mov w0, #0
        mov w1, #8
        adrp x2, first
        add x2, x2, :lo12:first
        adrp x3, hash_word
        add x3, x3, :lo12:hash_word
        adrp x8, __imp_RtlCaptureStackBackTrace
        ldr x8, [x8, :lo12:__imp_RtlCaptureStackBackTrace]
        blr x8
        mov w0, #90
#elif defined(BAD_ALIAS)
        // Output may not overlap the canonical saved frame being inspected.
        // This is a one-word original buffer-alias rejection test, never an
        // attempt to run or transfer guest control through modified metadata.
        mov w0, #0
        mov w1, #1
        mov x2, sp
        mov x3, xzr
        adrp x8, __imp_RtlCaptureStackBackTrace
        ldr x8, [x8, :lo12:__imp_RtlCaptureStackBackTrace]
        blr x8
        mov w0, #91
#else
        // Oversize count relative to this short stack: only the three actual
        // guest return PCs are written (never the outer RETURN sentinel).
        CAPTURE 0, 8, first
inner_return_1:
        cmp w0, #3
        b.ne fail_1
        BUFFER first
        EQUAL 0, inner_return_1, fail_1
        EQUAL 8, middle_return, fail_1
        EQUAL 16, start_return, fail_1
        SENTINEL 24, fail_1
        SENTINEL 32, fail_1
        SENTINEL 40, fail_1
        SENTINEL 48, fail_1
        SENTINEL 56, fail_1

        // Skip the import return PC, then capture exactly one caller.
        CAPTURE 1, 1, second
inner_return_2:
        cmp w0, #1
        b.ne fail_2
        BUFFER second
        EQUAL 0, middle_return, fail_2
        SENTINEL 8, fail_2
        SENTINEL 16, fail_2
        SENTINEL 24, fail_2
        SENTINEL 32, fail_2
        SENTINEL 40, fail_2
        SENTINEL 48, fail_2
        SENTINEL 56, fail_2

        // Limit count even though an additional guest caller is available.
        CAPTURE 0, 2, third
inner_return_3:
        cmp w0, #2
        b.ne fail_3
        BUFFER third
        EQUAL 0, inner_return_3, fail_3
        EQUAL 8, middle_return, fail_3
        SENTINEL 16, fail_3
        SENTINEL 24, fail_3
        SENTINEL 32, fail_3
        SENTINEL 40, fail_3
        SENTINEL 48, fail_3
        SENTINEL 56, fail_3
        mov w0, #0
        b inner_end

fail_1:
        mov w0, #11
        b inner_end
fail_2:
        mov w0, #12
        b inner_end
fail_3:
        mov w0, #13
#endif
inner_end:
        .seh_startepilogue
#ifdef FULL_XDATA
        // A genuine non-terminal full epilogue scope resets SP from FP
        // before restoring the frame pair. The trailing unreachable NOP
        // prevents the assembler's compact implicit end-of-function scope.
        mov sp, x29
        .seh_set_fp
#endif
        ldp x29, x30, [sp], #64
        .seh_save_fplr_x 64
        .seh_endepilogue
        ret
#ifdef FULL_XDATA
        nop
#endif
        .seh_endproc

        .data
        .p2align 3
first:
        .rept 8
        .quad 0x777
        .endr
second:
        .rept 8
        .quad 0x777
        .endr
third:
        .rept 8
        .quad 0x777
        .endr
hash_word:
        .long 0x777
