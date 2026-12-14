//! ARM64 execution state: private to ISA mechanisms, never a transfer ABI.
pub const ELF_MACHINE: u16 = 183;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PageTableSlot {
    pub directory_index: usize,
    pub frame: u64,
}
impl PageTableSlot {
    pub const EMPTY: Self = Self {
        directory_index: usize::MAX,
        frame: 0,
    };
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AddressSpace {
    pub root: u64,
    pub pdpt: u64,
    pub directory: u64,
    /// Leaves are found through the owned directory; metadata stays small.
    pub tables: usize,
    /// Every heap-window page below this address is mapped (0: none known).
    pub heap_hint: u64,
}
impl AddressSpace {
    pub const EMPTY: Self = Self {
        root: 0,
        pdpt: 0,
        directory: 0,
        tables: 0,
        heap_hint: 0,
    };
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(C, align(16))]
pub struct FpuState(pub [u8; 528]);
impl FpuState {
    pub const INITIAL: Self = Self([0; 528]);
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(C)]
pub struct ExecutionContext {
    registers: [u64; 31],
    sp: u64,
    pc: u64,
    status: u64,
}
pub const EMPTY_CONTEXT: ExecutionContext = ExecutionContext {
    registers: [0; 31],
    sp: 0,
    pc: 0,
    status: 0,
};
impl ExecutionContext {
    pub fn entry(pc: u64, sp: u64, arguments: [u64; 5]) -> Self {
        let mut frame = EMPTY_CONTEXT;
        frame.pc = pc;
        frame.sp = sp;
        frame.registers[..5].copy_from_slice(&arguments);
        frame
    }
    pub fn syscall(&self) -> (u64, [u64; 3]) {
        (
            self.registers[8],
            [self.registers[0], self.registers[1], self.registers[2]],
        )
    }
    pub fn pc(&self) -> u64 {
        self.pc
    }
    pub fn stack_pointer(&self) -> u64 {
        self.sp
    }
}
const _: () = {
    assert!(core::mem::size_of::<ExecutionContext>() == 272);
    assert!(core::mem::size_of::<FpuState>() == 528);
};

/// AAPCS64 integer argument registers x0..x5, `ENTRY_ARGUMENTS` of them.
const ARGUMENT_SLOTS: [usize; crate::arch::ENTRY_ARGUMENTS] = [0, 1, 2, 3, 4, 5];

impl crate::arch::ExecutionState for ExecutionContext {
    fn argument(&self, index: usize) -> u64 {
        self.registers[ARGUMENT_SLOTS[index]]
    }
    fn set_argument(&mut self, index: usize, value: u64) {
        self.registers[ARGUMENT_SLOTS[index]] = value;
    }
    fn set_stack(&mut self, value: u64) {
        self.sp = value;
    }
    fn set_result(&mut self, value: i64) {
        self.registers[0] = value as u64;
    }
}
impl ExecutionContext {
    pub fn as_ptr(&self) -> *const u64 {
        (self as *const Self).cast()
    }
    /// Resume at the `svc` (4 bytes) that trapped, registers unchanged.
    pub fn restart_svc(&mut self) {
        self.pc -= 4;
    }
}

pub const USER_RED_ZONE: u64 = 0;

/// ESR_EL1.EC occupies bits 31:26 even when ISS2 is present above bit 31.
pub const fn exception_class(esr: u64) -> u64 {
    (esr >> 26) & 0x3f
}

pub fn memory_fault(esr: u64) -> crate::arch::MemoryFault {
    use crate::arch::{Access, FaultClass, MemoryFault};
    let ec = exception_class(esr);
    let fsc = esr & 63;
    MemoryFault {
        class: match fsc {
            4..=7 => FaultClass::Translation,
            12..=15 => FaultClass::Permission,
            0x21 => FaultClass::Alignment,
            _ => FaultClass::Other,
        },
        access: if ec == 0x20 {
            Access::Execute
        } else if esr & (1 << 6) != 0 {
            Access::Write
        } else {
            Access::Read
        },
        from_user: matches!(ec, 0x20 | 0x24),
    }
}

pub fn normalize_user_exception(vector: u64, error: u64, address: u64) -> crate::arch::UserFault {
    use crate::arch::{FaultClass, UserFault};
    if matches!(vector, 0x20 | 0x24) {
        let m = memory_fault(error);
        UserFault {
            class: m.class,
            access: Some(m.access),
            from_user: m.from_user,
            address,
        }
    } else {
        UserFault {
            class: match vector {
                0 => FaultClass::Undefined,
                0x22 | 0x26 => FaultClass::Alignment,
                0x2c => FaultClass::FloatingPoint,
                _ => FaultClass::Other,
            },
            access: None,
            from_user: true,
            address,
        }
    }
}
