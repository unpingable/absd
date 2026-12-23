/* The one direct kernel-call shim the C kit uses (kernel contract:
   `int $0x80`, number in RAX, arguments in RDI, RSI, RDX, result in RAX).
   Everything else goes through the runtime's __absd_std_* hooks. The
   numbers match runtime/src/lib.rs (SYS_TIME, SYS_SLEEP). */
#ifndef ABSD_SYSCALL_H
#define ABSD_SYSCALL_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ABSD_SYS_TIME  17
#define ABSD_SYS_SLEEP 18   /* argument: timer ticks (about 1 ms each); zero yields */
#define ABSD_SYS_WAIT_READABLE 0x7fa8
#define ABSD_WAIT_READABLE_MAX 11
#define ABSD_WAIT_READABLE_POLL UINT64_MAX

static inline long absd_sys3(long n, long a, long b, long c) {
    long r;
    __asm__ volatile("int $0x80" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c) : "memory");
    return r;
}

/* ABI 1 additive call. Kernel validation applies even for count zero;
   old kernels return -38. Returns a positional ready mask or negative error. */
static inline int64_t absd_wait_readable(const uint64_t *handles,
                                       uint64_t count, uint64_t ticks) {
    return absd_sys3(ABSD_SYS_WAIT_READABLE, (long)(uintptr_t)handles,
                     (long)count, (long)ticks);
}

/* ABI 2 additive call (#231): wait_outcome_pc(handle, record, ticks) is wait
   writing ABSD_OUTCOME_PC_BYTES: the 32-byte outcome, then the faulting PC
   (zero unless faulted). Old kernels return -38. C programs reach it through
   __absd_std_process_wait_outcome_pc (absd/runtime.h), which falls back. */
#define ABSD_SYS_WAIT_OUTCOME_PC 0x7faa
#define ABSD_OUTCOME_PC_BYTES 40

/* Keyboard ABI 1 is additive. These constants describe 64 little-endian wire
   bytes, not a native C struct. Identity numbers are not handles or authority. */
#define ABSD_SYS_KEYBOARD_CONTROL 0x7fa9
#define ABSD_KEYBOARD_OPEN_ADMIN 0
#define ABSD_KEYBOARD_DESIGNATE_SELF 1
/* Operation 2 is unused; raw requests remain kernel-validated. */
#define ABSD_KEYBOARD_CLAIM 3
#define ABSD_KEYBOARD_REVOKE 4
#define ABSD_KEYBOARD_RECORD_BYTES 64
#define ABSD_KEYBOARD_VERSION 1
#define ABSD_KEYBOARD_PRESS 1
#define ABSD_KEYBOARD_RELEASE 2
#define ABSD_KEYBOARD_SYNC 3
#define ABSD_KEYBOARD_LOST 4
#define ABSD_KEYBOARD_BASELINE_VALID 1
#define ABSD_KEYBOARD_LOSS_MALFORMED 1
#define ABSD_KEYBOARD_LOSS_ROLLOVER 2
#define ABSD_KEYBOARD_LOSS_UNSUPPORTED 3
#define ABSD_KEYBOARD_LOSS_OVERFLOW 4
#define ABSD_KEYBOARD_VERSION_OFFSET 0
#define ABSD_KEYBOARD_KIND_OFFSET 2
#define ABSD_KEYBOARD_FLAGS_OFFSET 4
#define ABSD_KEYBOARD_SEAT_OFFSET 8
#define ABSD_KEYBOARD_ATTACHMENT_OFFSET 16
#define ABSD_KEYBOARD_LEASE_OFFSET 24
#define ABSD_KEYBOARD_SEQUENCE_OFFSET 32
#define ABSD_KEYBOARD_TICKS_OFFSET 40
#define ABSD_KEYBOARD_USAGE_OFFSET 48
#define ABSD_KEYBOARD_EDGE_MODIFIERS_OFFSET 50
#define ABSD_KEYBOARD_BASELINE_MODIFIERS_OFFSET 48
#define ABSD_KEYBOARD_KEY_COUNT_OFFSET 49
#define ABSD_KEYBOARD_KEYS_OFFSET 50
#define ABSD_KEYBOARD_REASON_OFFSET 56
#define ABSD_KEYBOARD_OMITTED_OFFSET 60

/* x86-64 kit only, like absd_sys3. Every request reaches the kernel, including
   invalid shape; unsupported kernels return -38. No implicit close, duplicate,
   or transfer. The caller owns explicit handle closure. */
static inline int64_t absd_keyboard_control(uint64_t handle, uint64_t op, uint64_t arg) {
    return absd_sys3(ABSD_SYS_KEYBOARD_CONTROL, (long)handle, (long)op, (long)arg);
}
static inline int64_t absd_keyboard_admin_open(void) {
    return absd_keyboard_control(0, ABSD_KEYBOARD_OPEN_ADMIN, 0);
}
static inline int64_t absd_keyboard_designate_self(uint64_t admin) {
    return absd_keyboard_control(admin, ABSD_KEYBOARD_DESIGNATE_SELF, 0);
}
static inline int64_t absd_keyboard_claim(uint64_t claim) {
    return absd_keyboard_control(claim, ABSD_KEYBOARD_CLAIM, 0);
}
static inline int64_t absd_keyboard_revoke(uint64_t admin) {
    return absd_keyboard_control(admin, ABSD_KEYBOARD_REVOKE, 0);
}

#ifdef __cplusplus
}
#endif
#endif
