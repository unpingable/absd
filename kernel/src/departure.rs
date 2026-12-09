//! Executable x86 departure predicate, fed actual registers under the BKL.
//! A passing host snapshot is not evidence of a hardware transition. Runtime
//! uses this before its departure acknowledgement can release CPU ownership.
#[derive(Clone, Copy, Debug)]
pub struct X86Departure {
    pub stack_base: u64,
    pub stack_top: u64,
    pub rsp: u64,
    pub on_cpu_stack: bool,
    pub tss_rsp0: u64,
    pub cpu_entry_top: u64,
    pub process_root: u64,
    pub cr3: u64,
    pub boot_root: u64,
    pub cr4: u64,
}
impl X86Departure {
    pub fn check(self) -> Result<(), &'static str> {
        if self.stack_base == 0 || self.stack_top <= self.stack_base {
            return Err("outgoing task has no kernel stack");
        }
        if !self.on_cpu_stack {
            return Err("handoff is not on a CPU-owned stack");
        }
        if (self.stack_base..self.stack_top).contains(&self.rsp) {
            return Err("CPU still uses outgoing stack");
        }
        if (self.stack_base..=self.stack_top).contains(&self.tss_rsp0) {
            return Err("TSS still names outgoing stack");
        }
        if self.tss_rsp0 != self.cpu_entry_top {
            return Err("TSS is not on CPU entry stack");
        }
        if self.cr3 == self.process_root {
            return Err("CPU still loads outgoing CR3");
        }
        if self.cr3 != self.boot_root {
            return Err("CPU has not loaded boot CR3");
        }
        // A non-PCID CR3 load invalidates non-global user translations. User
        // leaves are created without the global bit. No PCID/no-flush protocol
        // is implemented here, so such a mode must refuse the acknowledgement.
        if self.cr4 & (1 << 17) != 0 {
            return Err("PCID translations are not fenced");
        }
        Ok(())
    }
}
