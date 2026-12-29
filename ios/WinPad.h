
#ifndef WINPAD_H
#define WINPAD_H
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Synchronous. Supply three disjoint buffers valid for the duration of the call.
// report is NUL terminated UTF-8. A return of 1 also fills bgra (320x200,
// top row first). 0 means completion without a frame, negatives are errors.
int32_t winpad_run(const uint8_t *exe, size_t len, char *report, size_t capacity,
                   uint8_t *bgra, size_t pixels_len);

// Same contract. Only program bytes known at build time are eligible.
int32_t winpad_run_aot(const uint8_t *exe, size_t len, char *report, size_t capacity,
                       uint8_t *bgra, size_t pixels_len);

// Hybrid: exact AOT matches, eligible native spans, then checked fallback.
int32_t winpad_run_hybrid(const uint8_t *exe, size_t len, char *report, size_t capacity,
                          uint8_t *bgra, size_t pixels_len);

// Same contract; portable predecoded blocks, exact bundled samples only.
int32_t winpad_run_block(const uint8_t *exe, size_t len, char *report, size_t capacity,
                         uint8_t *bgra, size_t pixels_len);

// Run the embedded original EXE, DLLs and API-set schema; no file access.
// use_aot must be 0 (interpreter), 1 (build-time sample), 2 (block sample), or 4 (hybrid). No frame.
int32_t winpad_run_linked_sample(int32_t use_aot, char *report, size_t capacity);

// Run the embedded static DLL process-attach sample; same mode/report contract.
int32_t winpad_run_attach_sample(int32_t use_aot, char *report, size_t capacity);

// Run the embedded linked static TLS startup sample; same mode/report contract.
int32_t winpad_run_tls_sample(int32_t use_aot, char *report, size_t capacity);

// Run the embedded guest delay-load sample. Interpreter only, no mode selector.
int32_t winpad_run_delay_sample(char *report, size_t capacity);

// Run the embedded guest bound-reservation sample. Interpreter only.
int32_t winpad_run_bound_sample(char *report, size_t capacity);

// Run the original guest input replay from a fresh session. use_aot is 0, 1, 2, or 4;
// virtual_key is 0x41 (A) or 0x42 (B), x is 0..319 and y is 0..199.
// Report and BGRA buffers must be disjoint; status 1 means a guest frame.
int32_t winpad_run_input_sample(int32_t use_aot, uint8_t virtual_key,
                                uint16_t x, uint16_t y, char *report, size_t capacity,
                                uint8_t *bgra, size_t pixels_len);

// Host only. Read the metadata of a stored ISO, WIM or ESD.
int32_t winpad_inspect_media(const char *path, char *report, size_t capacity);

#ifdef __cplusplus
}
#endif
#endif
