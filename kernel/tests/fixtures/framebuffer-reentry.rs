use super::super::IRQ;
use super::*;
use std::sync::Mutex;

static LOCK: Mutex<()> = Mutex::new(());

fn with_framebuffer(test: impl FnOnce(Geometry, *const u8)) {
    let _lock = LOCK.lock().unwrap();
    let geometry = Geometry::direct(
        640,
        104,
        2560,
        32,
        Channel { shift: 16, bits: 8 },
        Channel { shift: 8, bits: 8 },
        Channel { shift: 0, bits: 8 },
    )
    .unwrap();
    let mut pixels = vec![0; geometry.bytes()];
    let address = pixels.as_mut_ptr();
    unsafe {
        // A failed draw prevents Terminal::leave from dropping foreground
        // ownership. Give each simulated boot its own initial terminal.
        *core::ptr::addr_of_mut!(TERMINAL) = Terminal::new();
        *core::ptr::addr_of_mut!(MANAGED_TERMINAL) = false;
        *core::ptr::addr_of_mut!(STATE) = Some(State {
            console: TextConsole::new(geometry, &mut *core::ptr::addr_of_mut!(HISTORY)),
            address: address as u64,
            physical: 0x1000,
            bytes: geometry.bytes(),
        });
    }
    set_draw_status(DrawStatus::Idle);
    clear();
    test(geometry, address);
    unsafe { *core::ptr::addr_of_mut!(STATE) = None };
}

#[test]
fn irq_queries_leave_the_console_usable() {
    with_framebuffer(|_, _| {
        IRQ.set(Some(|| {
            assert_eq!(position(), None);
            assert!(summary().is_none());
            assert_eq!(extent(), None);
            assert_eq!(verify((0, 0), b""), Err((0, 0)));
            fault_colors();
            assert!(
                draw_status() == DrawStatus::Drawing,
                "a query latched failure"
            );
        }));
        clear_display();
        assert!(IRQ.get().is_none(), "the IRQ window was never opened");
        put(b'X');
        assert_eq!(position(), Some((1, 0)));
        assert_eq!(
            state().unwrap().console.colors(),
            (fbcon::FOREGROUND, fbcon::BACKGROUND)
        );
        assert_eq!(verify((0, 0), b"X"), Ok(1));
    });
}

#[test]
fn irq_put_during_clear_cannot_leave_a_ghost_glyph() {
    with_framebuffer(|geometry, pixels| {
        IRQ.set(Some(|| put(b'X')));
        clear_display();
        assert!(IRQ.get().is_none(), "the IRQ window was never opened");
        let top = unsafe { core::slice::from_raw_parts(pixels, geometry.pitch * 13) };
        let background = geometry.encode(fbcon::BACKGROUND).to_le_bytes();
        assert!(
            top.as_chunks::<4>()
                .0
                .iter()
                .all(|&pixel| pixel == background),
            "ghost glyph in cleared row"
        );
        assert!(
            draw_status() == DrawStatus::Failed,
            "nested writer did not fail-stop"
        );
        put(b'Y');
        assert_eq!(position(), None);
    });
}

#[test]
fn terminal_fault_retires_an_interrupted_draw() {
    with_framebuffer(|_, _| {
        abandon_draw();
        assert!(draw_status() == DrawStatus::Idle);
        IRQ.set(Some(|| {
            abandon_draw();
            assert!(
                draw_status() == DrawStatus::Failed,
                "terminal fault left drawing active"
            );
        }));
        clear_display();
        assert!(IRQ.get().is_none(), "the IRQ window was never opened");
        assert!(
            draw_status() == DrawStatus::Failed,
            "returning owner reopened the console"
        );
    });
}

#[test]
fn terminal_fault_latches_failed_during_managed_drawing() {
    with_framebuffer(|_, _| {
        managed_terminal(true);
        terminal_foreground(true);
        write(b"\x1b[?1h\x1b=", true);
        assert_eq!(key_modes(), (true, true));
        IRQ.set(Some(|| {
            assert_eq!(key_modes(), (true, true));
            assert!(summary().is_none());
            abandon_draw();
            assert_eq!(key_modes(), (false, false));
        }));
        write(b"managed output long enough to take a drawing window", true);
        assert!(IRQ.get().is_none());
        assert!(draw_status() == DrawStatus::Failed);
        assert_eq!(key_modes(), (false, false));
    });
}

#[test]
fn unpaced_managed_scroll_opens_irq_window_under_drawing_guard() {
    with_framebuffer(|_, _| {
        managed_terminal(true);
        write(b"\x1b[8;1H", true);
        IRQ.set(Some(|| {
            assert!(draw_status() == DrawStatus::Drawing);
            assert!(summary().is_none());
        }));
        put(b'X');
        assert!(IRQ.get().is_some(), "a single cell opened an IRQ window");
        put(b'\n');
        // Clean up the fixture before reporting a missing window.
        let window_opened = IRQ.take().is_none();
        assert!(draw_status() == DrawStatus::Idle);
        managed_terminal(false);
        assert!(window_opened, "unpaced scroll never opened an IRQ window");
        assert_eq!(position(), Some((1, 7)));
    });
}

#[test]
fn unpaced_scroll_repairs_pixels_after_external_writes() {
    with_framebuffer(|geometry, pixels| {
        let seed = || {
            managed_terminal(false);
            managed_terminal(true);
            write(b"\x1b[?25l", false);
            let (_, rows) = terminal_size().unwrap();
            for _ in 1..rows {
                write(b"X\r\n", false);
            }
            put(b'X');
        };
        let snapshot = || unsafe { core::slice::from_raw_parts(pixels, geometry.bytes()) }.to_vec();

        seed();
        let before_scroll = snapshot();
        put(b'\n');
        let expected = snapshot();
        assert!(
            expected != before_scroll,
            "the clean scroll must change pixels"
        );

        seed();
        let damage = [0; 8 * 13 * 4];
        write_rect(geometry, 0, 0, 8, 13, 8 * 4, &damage).unwrap();
        assert!(
            snapshot() != before_scroll,
            "write_rect did not damage a cell"
        );
        put(b'\n');
        let after_rect = snapshot();

        seed();
        clear();
        assert!(
            snapshot() != before_scroll,
            "clear did not damage the screen"
        );
        put(b'\n');
        let after_clear = snapshot();
        managed_terminal(false);

        assert!(after_rect == expected, "scroll left damage from write_rect");
        assert!(after_clear == expected, "scroll left damage from clear");
    });
}

#[test]
fn emergency_text_uses_the_managed_cursor() {
    with_framebuffer(|geometry, pixels| {
        managed_terminal(true);
        write(b"\x1b[3;4H", true);
        managed_terminal(false);
        assert_eq!(position(), Some((3, 2)));
        fault_colors();
        put(b'F');
        let frame = unsafe { core::slice::from_raw_parts(pixels, geometry.bytes()) };
        let console = &state().unwrap().console;
        assert!(console.cell_matches(frame, 3, 2, b'F', console.colors()));
    });
}
