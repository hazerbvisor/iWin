#ifndef WINPAD_H
#define WINPAD_H
#include <stddef.h>
#include <stdint.h>
#ifdef __APPLE__
#include <TargetConditionals.h>
#if TARGET_OS_IOS && !TARGET_OS_SIMULATOR && defined(__arm64__)
#include <sys/sysctl.h>
#include <unistd.h>
#include <dlfcn.h>
#include <CoreFoundation/CoreFoundation.h>
#include <mach/mach.h>
#if __has_include(<IOKit/IOKitKeys.h>)
#include <IOKit/IOKitKeys.h>
#endif
#ifndef kIORegistryEntryPropertyKeysKey
#define kIORegistryEntryPropertyKeysKey "IORegistryEntryPropertyKeys"
#endif
int32_t winpad_direct_session(void);
int32_t winpad_install_pool(uintptr_t,uintptr_t,size_t);
int32_t winpad_jit_probe(int32_t,int32_t,char*,size_t);

static inline uint64_t iwin_phys_footprint(void) {
    task_vm_info_data_t info = {0};
    mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
    if (task_info(mach_task_self(),TASK_VM_INFO,(task_info_t)&info,&count) != KERN_SUCCESS) return 0;
    return info.phys_footprint;
}

static inline int iwin_debug_state(void) {
    int (*status)(pid_t,unsigned,void*,size_t) = dlsym(RTLD_DEFAULT,"csops");
    uint32_t flags = 0;
    if (!status || status(getpid(),0,&flags,sizeof(flags))) return -1;
    if (!(flags & 4)) return -2; // CS_GET_TASK_ALLOW
    struct kinfo_proc proc = {0};
    int mib[] = {CTL_KERN,KERN_PROC,KERN_PROC_PID,getpid()};
    size_t size = sizeof(proc);
    if (sysctl(mib,4,&proc,&size,NULL,0) || size != sizeof(proc)) return -1;
    return ((flags & 0x10000000) ? 1 : 0) | ((proc.kp_proc.p_flag & P_TRACED) ? 2 : 0);
}

static inline int iwin_txm(void) {
    void *io = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_LAZY);
    if (!io) return -1;
    mach_port_t (*entry)(mach_port_t,const char*) = dlsym(io,"IORegistryEntryFromPath");
    CFTypeRef (*property)(mach_port_t,CFStringRef,CFAllocatorRef,uint32_t) = dlsym(io,"IORegistryEntryCreateCFProperty");
    int (*releaseEntry)(mach_port_t) = dlsym(io,"IOObjectRelease");
    int result = -1;
    if (entry && property && releaseEntry) {
        mach_port_t map = entry(0,"IODeviceTree:/chosen/memory-map");
        if (map) {
            CFTypeRef keys = property(map,CFSTR(kIORegistryEntryPropertyKeysKey),NULL,0);
            if (keys && CFGetTypeID(keys)==CFArrayGetTypeID()) {
                result = CFArrayContainsValue(keys,CFRangeMake(0,CFArrayGetCount(keys)),CFSTR("TXM"));
            }
            if (keys) CFRelease(keys);
            releaseEntry(map);
        }
    }
    dlclose(io);
    return result;
}

// Only called after a fresh, requested universal.js attachment.
static inline int iwin_prepare_pool(void) {
    if (iwin_debug_state()!=3) return 0;
    const vm_size_t length = vm_page_size;
    register uintptr_t rx __asm__("x0") = 0;
    register uintptr_t size __asm__("x1") = length;
    __asm__ volatile("mov x16, #1\n\tbrk #0xf00d" : "+r"(rx), "+r"(size) :: "x16", "memory");
    vm_address_t address = rx, alias = 0;
    vm_prot_t cur = 0, max = 0;
    mach_port_t task = mach_task_self();
    int ok = address && !(address % length) &&
        vm_remap(task,&alias,length,0,VM_FLAGS_ANYWHERE,task,address,FALSE,&cur,&max,VM_INHERIT_NONE)==KERN_SUCCESS &&
        vm_protect(task,alias,length,FALSE,VM_PROT_READ|VM_PROT_WRITE)==KERN_SUCCESS &&
        vm_protect(task,address,length,FALSE,VM_PROT_READ|VM_PROT_EXECUTE)==KERN_SUCCESS;
    if (iwin_debug_state()==3) {
        __asm__ volatile("mov x16, #0\n\tbrk #0xf00d" ::: "x16", "memory");
    } else ok = 0;
    extern int32_t winpad_install_pool(uintptr_t,uintptr_t,size_t);
    if (ok && iwin_debug_state()==1 && winpad_install_pool(address,alias,length)) return 1;
    if (alias) vm_deallocate(task,alias,length);
    if (address && !(address % length)) vm_deallocate(task,address,length);
    return 0;
}
#endif
#endif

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
