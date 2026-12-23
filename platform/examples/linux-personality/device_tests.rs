use super::*;

fn field(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

#[test]
fn framebuffer_records_agree_on_geometry_stride_and_color_fields() {
    let fb = Framebuffer::new(640, 400).unwrap();
    let info = fb.variable_info();
    let fixed = fb.fixed_info();
    assert_eq!(field(&info, 0), 640);
    assert_eq!(field(&info, 4), 400);
    assert_eq!(field(&info, 24), 32);
    assert_eq!(
        [field(&info, 32), field(&info, 44), field(&info, 56)],
        [16, 8, 0]
    );
    assert_eq!(field(&fixed, 48), 640 * 4);
    assert_eq!(field(&fixed, 24), 640 * 400 * 4);
    assert!(Framebuffer::new(0, 400).is_none());
    assert!(Framebuffer::new(u32::MAX, 400).is_none());
}

#[test]
fn evdev_edges_use_the_advertised_codes_and_whole_records() {
    let mut console = Console::default();
    console.key(0x52, true, 1_234);
    console.key(0x52, false, 1_235);
    let first = console.events().front().unwrap();
    assert_eq!(&first[16..], &[1, 0, 103, 0, 1, 0, 0, 0]);
    assert_eq!(
        u64::from_le_bytes(first[8..16].try_into().unwrap()),
        234_000
    );
    assert_eq!(&console.events()[1][16..], &[0; 8]);
    assert_eq!(&console.events()[2][16..], &[1, 0, 103, 0, 0, 0, 0, 0]);
    let mut bits = [0; 96];
    key_bits(&mut bits);
    assert_ne!(bits[103 / 8] & (1 << (103 % 8)), 0);
}

#[test]
fn ps2_packets_preserve_button_edges_and_split_signed_deltas() {
    let mut mouse = Mouse::default();
    assert!(mouse.enqueue(300, 130, 1));
    assert!(mouse.enqueue(0, 0, 0));
    assert_eq!(
        mouse.bytes().iter().copied().collect::<Vec<_>>(),
        [0x29, 127, 129, 0x29, 127, 253, 0x09, 46, 0, 0x08, 0, 0,]
    );
}

#[test]
fn vt_refuses_switches_and_uses_linux_text_and_graphics_values() {
    let mut console = Console::default();
    assert!(!console.graphics());
    assert_eq!(console.set_display_mode(2), Err(-22));
    assert_eq!(console.set_display_mode(1), Ok(()));
    assert!(console.graphics());
    assert_eq!(console.set_display_mode(0), Ok(()));
    assert!(!console.graphics());
}

#[test]
fn failed_event_copyout_preserves_record_and_order() {
    let mut console = Console::default();
    console.key(0x52, true, 0);
    console.key(0x52, false, 0);
    assert_eq!(
        queue_read(console.events(), 4, |record| record, |_| Err(-14)),
        Err(-14)
    );
    let mut payload = Vec::new();
    assert_eq!(
        queue_read(
            console.events(),
            2,
            |record| record,
            |bytes| {
                payload.extend_from_slice(bytes);
                Ok(())
            }
        ),
        Ok(2 * EVENT_BYTES as u64)
    );
    assert_eq!(payload[20], 1);
    assert_eq!(console.events().front().unwrap()[20], 0);
}
