//! Consume the boot-scoped fixed button offer using the existing Diagnostics
//! grant. Service stdout/stderr cannot mint this typed kernel source. Delivery
//! is level-triggered; the lifecycle owner is invoked once even on repeats.
#[derive(Default)]
// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
pub struct Button {
    consumed: bool,
}
impl Button {
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn observe(&mut self, source: &[u8], flags: u32, text: &[u8], request: impl FnOnce()) {
        if !self.consumed
            && source == b"acpi.button"
            && flags == 0
            && text == b"fixed-power-button halt"
        {
            self.consumed = true;
            request();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn one_platform_press_one_lifecycle_request_even_when_reoffered() {
        let mut b = Button::default();
        let mut requests = 0;
        for _ in 0..20 {
            b.observe(b"acpi.button", 0, b"fixed-power-button halt", || {
                requests += 1
            });
        }
        assert_eq!(requests, 1);
    }
    #[test]
    fn service_text_unrelated_and_damaged_records_have_no_authority() {
        let mut b = Button::default();
        let mut requests = 0;
        for source in [
            b"service.sshd".as_slice(),
            b"service.served".as_slice(),
            b"service.fsd",
            b"kernel",
            b"ACPI",
        ] {
            b.observe(source, 0, b"fixed-power-button halt", || requests += 1);
        }
        for flags in [1, 2, 4, 8, 16, 31] {
            b.observe(b"acpi.button", flags, b"fixed-power-button halt", || {
                requests += 1
            });
        }
        for text in [
            b"shutdown".as_slice(),
            b"fixed-power-button halt\n",
            b"fixed-power-button restart",
        ] {
            b.observe(b"acpi.button", 0, text, || requests += 1);
        }
        assert_eq!(requests, 0);
        b.observe(b"acpi.button", 0, b"fixed-power-button halt", || {
            requests += 1
        });
        assert_eq!(requests, 1);
    }
}
