pub const IA32_EFER: u32 = 0xc0000080;
pub const IA32_STAR: u32 = 0xc0000081;
pub const IA32_LSTAR: u32 = 0xc0000082;
pub const IA32_FMASK: u32 = 0xc0000084;
pub const EFER_SYSCALL_ENABLE: u64 = 1;
pub const SYSCALL_FLAG_MASK: u64 = 0x54700;
pub const LINUX_RFLAGS_MASK: u64 = 0xcd5;

pub fn requires_supervisor(number: u64) -> bool {
    !matches!(number, 60 | 231)
}

pub fn call_parts(frame: &[u64; 20]) -> (u64, [u64; 6]) {
    (
        frame[14],
        [
            frame[10], frame[11], frame[12], frame[7], frame[9], frame[8],
        ],
    )
}

pub fn prepare_return(frame: &mut [u64; 20]) {
    frame[15] = frame[13];
    let flags = (frame[6] & LINUX_RFLAGS_MASK) | 0x202;
    frame[6] = flags;
    frame[17] = flags;
}

pub fn return_frame(frame: &mut [u64; 20], result: u64) {
    prepare_return(frame);
    frame[14] = result;
}

/// The saved user PC after `SYSCALL` and the PC of the two-byte instruction.
pub fn trap_pcs(frame: &[u64; 20]) -> (u64, u64) {
    (frame[13].wrapping_sub(2), frame[13])
}

/// The whole of what a foreign reply may change under the `SYSCALL`
/// convention: RAX, RDX, the carry flag and the resume address. Every other
/// flag keeps the sanitised value `prepare_return` left.
pub fn apply_reply(
    context: &mut [u64; 20],
    result0: Option<u64>,
    result1: Option<u64>,
    carry: Option<bool>,
    pc: Option<u64>,
) {
    if let Some(value) = result0 {
        context[14] = value;
    }
    if let Some(value) = result1 {
        context[12] = value;
    }
    if let Some(carry) = carry {
        context[17] = (context[17] & !1) | u64::from(carry);
    }
    if let Some(pc) = pc {
        context[15] = pc;
    }
}

/// # Safety
///
/// Call only during BSP initialization, before any userspace SYSCALL can run.
#[cfg(feature = "linux-l1")]
pub unsafe fn configure() {
    unsafe extern "C" {
        static linux_syscall_stub: u8;
    }
    unsafe fn write(msr: u32, value: u64) {
        unsafe {
            core::arch::asm!(
                "wrmsr",
                in("ecx") msr,
                in("eax") value as u32,
                in("edx") (value >> 32) as u32,
                options(nomem, nostack, preserves_flags),
            );
        }
    }
    unsafe {
        let low: u32;
        let high: u32;
        core::arch::asm!(
            "rdmsr",
            in("ecx") IA32_EFER,
            out("eax") low,
            out("edx") high,
            options(nomem, nostack, preserves_flags),
        );
        let efer = (u64::from(high) << 32) | u64::from(low);
        write(IA32_EFER, efer | EFER_SYSCALL_ENABLE);
        write(IA32_STAR, 0x08_u64 << 32);
        // A low-region kernel enters through the alias, which every root
        // maps; the thunk leaves a split root before the identity stub runs.
        #[cfg(feature = "low-region")]
        let entry = {
            unsafe extern "C" {
                static split_syscall_entry: u8;
            }
            let _ = core::ptr::addr_of!(linux_syscall_stub);
            core::ptr::addr_of!(split_syscall_entry) as u64 + crate::layout::KERNEL_ALIAS_BASE
        };
        #[cfg(not(feature = "low-region"))]
        let entry = core::ptr::addr_of!(linux_syscall_stub) as u64;
        write(IA32_LSTAR, entry);
        #[cfg(not(absd_mutant_syscall_mask_keeps_ac))]
        write(IA32_FMASK, SYSCALL_FLAG_MASK);
        // Negative control: the mask loses AC; the read-back must stop the boot.
        #[cfg(absd_mutant_syscall_mask_keeps_ac)]
        write(IA32_FMASK, SYSCALL_FLAG_MASK & !0x4_0000);
        // What the CPU now holds, whatever wrote it: SYSCALL enters at the
        // checked target with AC (and the rest of the mask) cleared.
        let read = |msr: u32| {
            let (low, high): (u32, u32);
            core::arch::asm!(
                "rdmsr",
                in("ecx") msr,
                out("eax") low,
                out("edx") high,
                options(nomem, nostack, preserves_flags),
            );
            (u64::from(high) << 32) | u64::from(low)
        };
        let (target, mask) = (read(0xc000_0082), read(0xc000_0084));
        assert!(
            target == entry && mask == SYSCALL_FLAG_MASK && mask & 0x4_0000 != 0,
            "SYSCALL ENTRY UNSOUND target={target:#x} mask={mask:#x}"
        );
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::{
        IA32_FMASK, IA32_LSTAR, IA32_STAR, SYSCALL_FLAG_MASK, call_parts, requires_supervisor,
        return_frame,
    };
    use std::vec::Vec;

    #[test]
    fn linux_arguments_come_from_rdi_rsi_rdx_r10_r8_r9() {
        let mut frame = [0_u64; 20];
        for (index, value) in frame.iter_mut().enumerate() {
            *value = index as u64;
        }
        assert_eq!(call_parts(&frame), (14, [10, 11, 12, 7, 9, 8]));
    }

    #[test]
    fn return_uses_rcx_r11_and_sanitizes_dangerous_flags() {
        let mut frame = [0_u64; 20];
        frame[13] = 0x1234;
        frame[6] = 0x3ffff;
        return_frame(&mut frame, -14_i64 as u64);
        assert_eq!(frame[14], -14_i64 as u64);
        assert_eq!(frame[15], 0x1234);
        assert_eq!(frame[17], 0xed7);
        assert_eq!(frame[6], 0xed7);
        assert_eq!(frame[18], 0);
    }

    #[test]
    fn a_reply_changes_only_rax_rdx_carry_and_the_resume_address() {
        use super::{apply_reply, prepare_return, trap_pcs};
        let mut frame = [0_u64; 20];
        for (index, value) in frame.iter_mut().enumerate() {
            *value = 0x1000 + index as u64;
        }
        frame[6] = 0x3ffff;
        frame[13] = 0x20_1002;
        assert_eq!(trap_pcs(&frame), (0x20_1000, 0x20_1002));
        prepare_return(&mut frame);
        let before = frame;
        apply_reply(&mut frame, None, None, None, None);
        assert_eq!(frame, before);
        apply_reply(&mut frame, Some(22), Some(7), Some(true), None);
        let mut expected = before;
        expected[14] = 22;
        expected[12] = 7;
        expected[17] |= 1;
        assert_eq!(frame, expected);
        // Carry is the only flag: interrupts stay on, IOPL and TF stay off.
        assert_eq!(frame[17] & 0x3200, 0x200);
        assert_eq!(frame[17] & 0x100, 0);
        apply_reply(&mut frame, None, None, Some(false), Some(0x20_1000));
        expected[17] &= !1;
        expected[15] = 0x20_1000;
        assert_eq!(frame, expected);
    }

    #[test]
    fn exit_never_waits_for_a_lost_supervisor() {
        assert!(requires_supervisor(1));
        assert!(requires_supervisor(999));
        assert!(!requires_supervisor(60));
        assert!(!requires_supervisor(231));
    }

    #[test]
    fn argument_slots_match_the_actual_assembly_push_order() {
        let stub = include_str!("../../boot.S")
            .split("linux_syscall_stub:")
            .nth(1)
            .unwrap()
            .split("enter_kernel_context_and_reap:")
            .next()
            .unwrap();
        let pushes = stub
            .lines()
            .map(str::trim)
            .skip_while(|line| *line != "pushq %rax")
            .take(15)
            .filter_map(|line| line.strip_prefix("pushq %"))
            .collect::<Vec<_>>();
        assert_eq!(
            pushes,
            [
                "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "rbx", "rbp", "r12",
                "r13", "r14", "r15",
            ]
        );
        let slot = |register| 14 - pushes.iter().position(|item| *item == register).unwrap();
        assert_eq!((slot("r10"), slot("r8"), slot("r9")), (7, 9, 8));
        assert!(stub.contains("nway_epoch 8"));
    }

    #[test]
    fn syscall_msr_contract_targets_the_new_entry_and_masks_exceptions() {
        assert_eq!(IA32_STAR, 0xc0000081);
        assert_eq!(IA32_LSTAR, 0xc0000082);
        assert_eq!(IA32_FMASK, 0xc0000084);
        assert_eq!(SYSCALL_FLAG_MASK, 0x54700);
    }
}
