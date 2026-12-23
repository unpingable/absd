#![cfg_attr(target_os = "absd", feature(restricted_std))]
#![cfg_attr(target_os = "absd", feature(absd_fs_ext))]

#[path = "../mwm/mod.rs"]
mod mwm;

use mwm::{Canvas, Desktop, KeyEvent};

#[cfg(target_os = "absd")]
use absd_runtime::graphics::{Session, Stop};
#[cfg(target_os = "absd")]
use mwm::{Window, canvas, draw_title};

#[cfg(not(target_os = "absd"))]
fn main() {}

#[cfg(target_os = "absd")]
fn main() {
    absd_runtime::link_anchor();
    if std::env::args().skip(1).eq(["--scene-worker-v0"]) {
        if mwm::scene::worker(std::io::stdin().lock(), std::io::stdout().lock()).is_none() {
            std::process::exit(2)
        }
        return;
    }
    if let Err(stop) = run() {
        std::process::exit(stop.status());
    }
}

#[cfg(target_os = "absd")]
struct Client(std::process::Child);

#[cfg(target_os = "absd")]
impl Drop for Client {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

#[cfg(target_os = "absd")]
fn run() -> Result<(), Stop> {
    let mut session = Session::connect()?;
    let outcome = drive(&mut session);
    let released = session.release();
    outcome.and(released)
}

#[cfg(target_os = "absd")]
fn drive(session: &mut Session) -> Result<(), Stop> {
    let recovery_check = std::env::args().skip(1).eq(["--check-recovery"]);
    let mut desktop = Desktop::new(session.size());
    let (columns, rows) = desktop.window(0).client_cells();
    let (operator_columns, operator_rows) = desktop.window(1).client_cells();
    let mut terminal = mwm::terminal::Terminal::new(columns, rows);
    let mut operator = Canvas::new(operator_columns, operator_rows);
    let mut editor = mwm::editor::Editor::default();
    let (w, h) = desktop.window(2).client_cells();
    let mut page = Canvas::new(w, h);
    let mut ed = None;
    let start_shell = || mwm::terminal::spawn_shell(columns as u32, rows as u32).map(Client);
    let mut shell = start_shell().ok();
    let mut notice = String::new();
    if shell.is_none() {
        desktop.shell_exited(1);
        notice = "Cannot start shell. F3 retries.".into();
    }
    let mut repaint = true;
    let mut manager = match mwm::manager::Manager::start(1) {
        Ok(manager) => manager,
        Err(error) => {
            operator.write(format!("Cannot start scene manager: {error}\n").as_bytes());
            present_client(session, desktop.window(1), b"Startup failure", &mut operator, true)?;
            return Err(Stop::Failed);
        }
    };
    let mut fence = mwm::scene::Fence::default();
    let mut lost = false;
    let mut last_operator = 0;
    loop {
        if lost || !manager.alive() {
            let mut generation = manager.generation();
            drop(manager);
            desktop.retire_scene();
            terminal.clear_input();
            clear_screen(session, 0)?;
            operator.clear(canvas::rgb(0x10));
            operator.write(b"Window manager stopped.\nApplications remain attached.\nRelease keys and tap F9 to restart.");
            present_client(
                session,
                desktop.window(1),
                b"Session recovery",
                &mut operator,
                true,
            )?;
            fence.reset();
            loop {
                if let Some(k) = session.try_key()? {
                    if recovery_check && k.usage == 0x45 && k.pressed {
                        std::process::exit(70);
                    }
                    if fence.recover(k.usage, k.pressed, k.modifiers) {
                        generation = generation.checked_add(1).ok_or(Stop::Failed)?;
                        let Ok(mut next) = mwm::manager::Manager::start(generation) else {
                            return Err(Stop::Failed);
                        };
                        if next.plan(&desktop, 7, true, false).is_none() {
                            return Err(Stop::Failed);
                        }
                        manager = next;
                        break;
                    }
                } else {
                    fence.empty();
                    absd_runtime::sleep_ticks(1)
                }
            }
            notice = "Manager replaced. F2 editor, F3 terminal.".into();
            lost = false;
            repaint = true;
        }
        let mut interrupt = false;
        let mut editor_changed = false;
        // Bound each pass so sustained keyboard traffic cannot starve clients.
        for _ in 0..64 {
            let Some(key) = session.try_key()? else { break };
            let usage = key.usage;
            fence.observe(usage, key.pressed);
            if key.pressed {
                if recovery_check && usage == 0x43 {
                    interrupt = true;
                    break;
                }
                match usage {
                    0x45 if recovery_check => std::process::exit(70),
                    0x44 if desktop.focused() == 2
                        && (recovery_check
                            || (key.modifiers & 0x11 != 0 && key.modifiers & 0x44 != 0)) =>
                    {
                        if let Some(Client(child)) = &mut ed {
                            let _ = child.kill();
                        }
                        break;
                    }
                    0x3b => {
                        if ed.is_none() {
                            match mwm::editor::spawn() {
                                Ok(child) => {
                                    ed = Some(Client(child));
                                    editor = mwm::editor::Editor::default();
                                    notice.clear();
                                }
                                Err(e) => {
                                    desktop.opened(1);
                                    notice = format!("Cannot start ed: {e}");
                                }
                            }
                        }
                        if ed.is_some() {
                            desktop.opened(2);
                        }
                        repaint = true;
                        break;
                    }
                    0x3c => {
                        if shell.is_none() {
                            match start_shell() {
                                Ok(child) => {
                                    shell = Some(child);
                                    terminal = mwm::terminal::Terminal::new(columns, rows);
                                    notice.clear();
                                }
                                Err(e) => {
                                    desktop.opened(1);
                                    notice = format!("Cannot start shell: {e}");
                                }
                            }
                        }
                        if shell.is_some() {
                            desktop.opened(0);
                        }
                        repaint = true;
                        break;
                    }
                    _ => {}
                }
            }
            let operator_quit = desktop.focused() == 1 && usage == 20;
            editor_changed |=
                route_key(&mut desktop, &mut editor, usage, key.pressed, key.modifiers);
            if key.pressed
                && (operator_quit
                    || matches!(usage, 0x3d..=0x41)
                    || (key.modifiers & 0x11 != 0 && key.modifiers & 0x44 != 0))
            {
                repaint = true;
                break;
            }
            if desktop.should_return() {
                break;
            }
        }
        if desktop.should_return() {
            return Ok(());
        }
        route_terminal_input(&mut desktop, &mut terminal);
        let mut draw_editor = repaint || editor_changed;
        if let Some(Client(child)) = &mut shell {
            let result = terminal
                .write_input_with(|bytes| mwm::terminal::write_shell(child, bytes))
                .map_err(|_| ())
                .and_then(|_| {
                    let output = mwm::terminal::read_shell(child).map_err(|_| ())?;
                    terminal.write_output(&output);
                    terminal.poll_child(child).map_err(|_| ())
                });
            if !matches!(result, Ok(None)) {
                shell = None;
                desktop.shell_exited(1);
                notice = end_message("Shell", result);
                repaint = true;
            }
        }
        if let Some(Client(child)) = &mut ed {
            let result = editor
                .flush(|bytes| mwm::terminal::write_shell(child, bytes))
                .map_err(|_| ())
                .and_then(|_| {
                    let output = mwm::terminal::read_shell(child).map_err(|_| ())?;
                    if !output.is_empty() {
                        editor.output(&output);
                        draw_editor = true;
                    }
                    child.try_wait().map_err(|_| ())
                });
            if !matches!(result, Ok(None)) {
                ed = None;
                desktop.editor_exited();
                notice = end_message("Editor", result);
                repaint = true;
            }
        }
        if draw_editor && ed.is_some() {
            let (w, h) = desktop.window(2).client_cells();
            if (w, h) != page.size() {
                page = Canvas::new(w, h);
            }
            editor.draw(&mut page);
        }
        let now = absd_runtime::ticks();
        if repaint || now.saturating_sub(last_operator) >= 250 {
            last_operator = now;
            operator.clear(canvas::rgb(0x10));
            operator.write(format!(
                "ABSD operator\nticks: {now}\nfocus: {}\n\nF2  Editor     {}\nF3  Terminal   {}\nF4  Hide       F5  Tasks\nF6  Next       F7  Layout\nF8  Resize editor\nCtrl+Alt+arrows move\n{}\n{}",
                desktop.focused(), desktop.status(2), desktop.status(0), desktop.quit_hint(), notice
            ).as_bytes());
        }
        if repaint {
            clear_screen(session, 0)?;
        }
        let title: &[u8] = if shell.is_none() {
            b"terminal closed  F3 restart"
        } else {
            match desktop.policy() {
                mwm::Policy::Floating => b"terminal  F2 editor  F5 tasks  F6 focus  F7 monocle",
                mwm::Policy::Monocle => b"terminal  F2 editor  F5 tasks  F6 focus  F7 floating",
            }
        };
        let dirty = terminal.canvas_mut().dirty() as u8
            | ((operator.dirty() as u8) << 1)
            | ((page.dirty() as u8) << 2);
        let Some(plan) = manager.plan(&desktop, dirty, repaint, interrupt) else {
            lost = true;
            continue;
        };
        for (i, full) in plan {
            let (title, canvas): (&[u8], &mut Canvas) = match i {
                0 => (title, terminal.canvas_mut()),
                1 => (b"operator", &mut operator),
                _ => (b"ed  /home/operator  F5 tasks  F6 focus", &mut page),
            };
            let window = desktop.window(i);
            present_client(session, window, title, canvas, full)?;
        }
        repaint = false;
        absd_runtime::sleep_ticks(1);
    }
}

fn end_message(name: &str, result: Result<Option<std::process::ExitStatus>, ()>) -> String {
    match result {
        Ok(Some(status)) if status.success() => format!("{name} closed."),
        Ok(Some(status)) => format!("{name} stopped: {status}"),
        _ => format!("{name} lost its connection."),
    }
}

// Give the editor its keystrokes before the next event can change
// focus. Its submitted lines belong to this editor instance alone.
fn route_key(
    desktop: &mut Desktop,
    editor: &mut mwm::editor::Editor,
    usage: u16,
    pressed: bool,
    modifiers: u8,
) -> bool {
    desktop.key(usage, pressed, modifiers);
    let mut changed = false;
    for event in desktop.take_input(2) {
        if let Some(bytes) = hid_bytes(event) {
            if let [key] = bytes.as_slice() {
                editor.input(*key);
                changed = true;
            }
        }
    }
    changed
}

fn route_terminal_input(desktop: &mut Desktop, terminal: &mut mwm::terminal::Terminal) {
    // Two F6 presses can occur within a single input drain.
    if desktop.take_focus_change() {
        terminal.clear_input();
    }
    if desktop.focused() == 0 {
        for event in desktop.take_input(0) {
            if let Some(bytes) = hid_bytes(event) {
                terminal.queue_input(&bytes);
            }
        }
    } else {
        desktop.take_input(0);
        terminal.clear_input();
    }
    desktop.take_input(1);
}

fn prepare_present(canvas: &mut Canvas, full: bool) {
    if full {
        canvas.mark_all_damaged();
    }
}

#[cfg(target_os = "absd")]
fn clear_screen(session: &mut Session, color: u32) -> Result<(), Stop> {
    let (width, height) = session.size();
    let pixels = vec![color; (width * height) as usize];
    session.present_frame(width, height, &pixels)
}

#[cfg(target_os = "absd")]
fn present_client(
    session: &mut Session,
    window: Window,
    title: &[u8],
    canvas: &mut Canvas,
    full: bool,
) -> Result<(), Stop> {
    prepare_present(canvas, full);
    let (columns, _) = canvas.size();
    let mut title_canvas = Canvas::new(columns, 2);
    draw_title(&mut title_canvas, title, window.focused);
    let (width, _) = canvas.pixel_size();
    session.present(
        window.x,
        window.y,
        width,
        mwm::TITLE_HEIGHT as u32,
        &title_canvas.pixels()[..width as usize * mwm::TITLE_HEIGHT],
    )?;
    for damage in canvas.damage().collect::<Vec<_>>() {
        session.present(
            window.x,
            window.y + mwm::TITLE_HEIGHT as u32 + (damage.y * mwm::font8x13::GLYPH_HEIGHT) as u32,
            width,
            mwm::font8x13::GLYPH_HEIGHT as u32,
            canvas.row_pixels(damage.y),
        )?;
    }
    Ok(())
}

fn hid_bytes(event: KeyEvent) -> Option<Vec<u8>> {
    let usage = event.usage;
    let modifiers = event.modifiers;
    if modifiers & 0x11 != 0 {
        return Some(match usage {
            6 => vec![3],
            7 => vec![4],
            11 => vec![11],
            15 => vec![12],
            24 => vec![21],
            26 => vec![26],
            _ => return None,
        });
    }
    if modifiers & 0x44 != 0 {
        return None;
    }
    Some(match usage {
        40 => vec![b'\n'],
        42 => vec![0x7f],
        43 => vec![b'\t'],
        0x4f => b"\x1b[C".to_vec(),
        0x50 => b"\x1b[D".to_vec(),
        0x51 => b"\x1b[B".to_vec(),
        0x52 => b"\x1b[A".to_vec(),
        4..=29 => {
            let base = b'a' + (usage as u8 - 4);
            vec![if modifiers & 0x22 != 0 {
                base.to_ascii_uppercase()
            } else {
                base
            }]
        }
        30..=38 => {
            let shifted = modifiers & 0x22 != 0;
            vec![if shifted {
                b"!@#$%^&*("[usage as usize - 30]
            } else {
                b'1' + (usage as u8 - 30)
            }]
        }
        39 => vec![if modifiers & 0x22 != 0 { b')' } else { b'0' }],
        44 => vec![b' '],
        45 => vec![if modifiers & 0x22 != 0 { b'_' } else { b'-' }],
        46 => vec![if modifiers & 0x22 != 0 { b'+' } else { b'=' }],
        47 => vec![if modifiers & 0x22 != 0 { b'{' } else { b'[' }],
        48 => vec![if modifiers & 0x22 != 0 { b'}' } else { b']' }],
        49 => vec![if modifiers & 0x22 != 0 { b'|' } else { b'\\' }],
        51 => vec![if modifiers & 0x22 != 0 { b':' } else { b';' }],
        52 => vec![if modifiers & 0x22 != 0 { b'"' } else { b'\'' }],
        53 => vec![if modifiers & 0x22 != 0 { b'~' } else { b'`' }],
        54 => vec![if modifiers & 0x22 != 0 { b'<' } else { b',' }],
        55 => vec![if modifiers & 0x22 != 0 { b'>' } else { b'.' }],
        56 => vec![if modifiers & 0x22 != 0 { b'?' } else { b'/' }],
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::mwm::terminal::Terminal;
    use super::mwm::{Canvas, Desktop, Window, draw_title};
    use super::{prepare_present, route_terminal_input};

    #[test]
    fn terminal_is_80_by_30_and_damage_is_bounded() {
        let mut canvas = Canvas::new(80, 30);
        canvas.write(b"absd$ ");
        let damage = canvas.damage().collect::<Vec<_>>();
        assert_eq!(canvas.size(), (80, 30));
        assert!(damage.iter().all(|r| r.width > 0 && r.height > 0));
        assert!(
            damage
                .iter()
                .all(|r| r.x + r.width <= 80 && r.y + r.height <= 30)
        );
    }

    #[test]
    fn title_and_damage_follow_the_recovered_cells() {
        let mut canvas = Canvas::new(80, 30);
        draw_title(&mut canvas, b"terminal", true);
        assert_eq!(canvas.cell(1, 0).byte, b't');
        assert_eq!(canvas.cell(8, 0).byte, b'l');
        let damage = canvas.damage().collect::<Vec<_>>();
        assert!(damage.iter().any(|rect| rect.y == 0));
        assert_eq!(canvas.damage().count(), 0);
    }

    #[test]
    fn split_prompt_modes_and_cursor_controls_render_as_text_only() {
        let mut terminal = Terminal::new(80, 30);
        terminal.write_output(b"\x1b[?2004");
        terminal.write_output(b"habsd$ echo hi\r\nhi\r\n\x1b[?2004l");
        assert_eq!(terminal.text(), "absd$ echo hi\nhi\n");
        assert!(!terminal.text().contains("2004"));
    }

    #[test]
    fn operating_system_commands_never_render_as_text() {
        let mut terminal = Terminal::new(80, 30);
        terminal.write_output(b"\x1b]0;ignored title\x07absd$ ");
        assert_eq!(terminal.text(), "absd$\n");
    }

    #[test]
    fn child_output_is_bounded_and_input_preserves_escape_sequences() {
        let mut terminal = Terminal::new(80, 30);
        terminal.queue_input(&[0x1b, b'[', b'D']);
        terminal.write_output(&vec![b'x'; 4096]);
        assert!(terminal.pending_bytes() <= 4096);
        assert_eq!(terminal.take_input(), vec![0x1b, b'[', b'D']);
    }

    #[test]
    fn poll_child_reports_the_actual_exit() {
        let mut terminal = Terminal::new(80, 30);
        let mut child = std::process::Command::new("/bin/cat")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        child.kill().unwrap();
        for _ in 0..100 {
            if terminal.poll_child(&mut child).unwrap().is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(terminal.text().contains("process exited"));
    }

    #[test]
    fn f6_changes_focus_and_held_keys_are_reset() {
        let mut desktop = Desktop::new_for_test();
        desktop.key(6, true, 0);
        assert_eq!(desktop.input_for(0).len(), 1);
        desktop.key(0x3f, true, 0);
        assert_eq!(desktop.focused(), 1);
        assert!(desktop.input_for(0).is_empty());
        assert!(desktop.held_keys().is_empty());
    }

    #[test]
    fn losing_the_shell_keeps_the_operator_alive_until_quit() {
        let mut desktop = Desktop::new_for_test();
        desktop.shell_exited(0);
        assert!(desktop.operator_running());
        assert!(!desktop.should_return());
    }

    #[test]
    fn focus_change_discards_backpressured_terminal_input() {
        let mut desktop = Desktop::new_for_test();
        let mut terminal = Terminal::new(80, 30);
        desktop.key(6, true, 0);
        route_terminal_input(&mut desktop, &mut terminal);
        terminal.write_input_with(|_| Err(-11)).unwrap();
        assert!(terminal.pending_bytes() > 0);
        desktop.key(0x3f, true, 0);
        route_terminal_input(&mut desktop, &mut terminal);
        assert_eq!(terminal.pending_bytes(), 0);
        desktop.key(6, true, 0);
        route_terminal_input(&mut desktop, &mut terminal);
        assert_eq!(terminal.pending_bytes(), 0);
    }

    #[test]
    fn terminal_input_is_bounded_and_retained_under_backpressure() {
        let mut terminal = Terminal::new(80, 30);
        terminal.queue_input(&vec![b'x'; 5000]);
        assert_eq!(terminal.pending_bytes(), 4096);
        terminal
            .write_input_with(|bytes| {
                assert!(!bytes.is_empty());
                Err(-11)
            })
            .unwrap();
        assert_eq!(terminal.pending_bytes(), 4096);
        terminal.write_input_with(|_| Ok(100)).unwrap();
        assert_eq!(terminal.pending_bytes(), 3996);
    }

    #[test]
    fn full_present_restores_rows_whose_damage_was_already_consumed() {
        let mut canvas = Canvas::new(80, 30);
        canvas.write(b"mwm-note");
        assert_eq!(canvas.damage().count(), 30);
        prepare_present(&mut canvas, true);
        assert_eq!(canvas.damage().count(), 30);
        assert_eq!(canvas.damage().count(), 0);
        prepare_present(&mut canvas, false);
        assert_eq!(canvas.damage().count(), 0);
    }

    #[test]
    fn desktop_layout_and_client_cells_follow_the_display() {
        let desktop = Desktop::new((1024, 768));
        assert_eq!(desktop.window(0).client_cells(), (80, 30));
        assert_eq!(desktop.window(1).client_cells(), (40, 15));
        for screen in [(800, 600), (640, 480), (1920, 1080)] {
            let desktop = Desktop::new(screen);
            for index in 0..2 {
                let window = desktop.window(index);
                assert!(window.x + window.width <= screen.0);
                assert!(window.y + window.height <= screen.1);
                assert!(window.client_cells().0 > 0 && window.client_cells().1 > 0);
            }
        }
    }

    #[test]
    fn monocle_centers_one_window_and_restores_floating_positions() {
        for (w, h) in [(640, 480), (1024, 768), (1920, 1080)] {
            let mut d = Desktop::new((w, h));
            d.key(0x4f, true, 0x05);
            let saved = [d.window(0), d.window(1)];
            d.key(0x40, true, 0);
            d.key(0x40, false, 0);
            for i in 0..2 {
                assert_eq!(d.focused(), i);
                assert!(d.visible(i) && !d.visible(1 - i));
                let win = d.window(i);
                assert_eq!((win.x, win.y), ((w - win.width) / 2, (h - win.height) / 2));
                d.key(0x50, true, 0x05);
                assert_eq!(win, d.window(i));
                d.key(0x3f, true, 0);
            }
            d.key(0x40, true, 0);
            assert!(d.visible(0) && d.visible(1));
            assert_eq!([d.window(0), d.window(1)], saved);
        }
    }

    #[test]
    fn monocle_focus_roundtrip_keeps_output_and_discards_obsolete_input() {
        let mut d = Desktop::new_for_test();
        let mut t = Terminal::new(80, 30);
        d.key(0x40, true, 0);
        t.queue_input(b"stale");
        d.key(0x3f, true, 0);
        assert!(!d.visible(0));
        t.write_output(b"background");
        d.key(6, true, 0);
        d.key(0x3f, true, 0);
        d.key(4, true, 0);
        route_terminal_input(&mut d, &mut t);
        assert_eq!(t.take_input(), b"a");
        assert_eq!(
            t.text(),
            "background
"
        );
        assert!(d.visible(0));
        d.shell_exited(0);
        d.key(0x3f, true, 0);
        assert!(d.visible(1) && !d.visible(0));
        assert!(d.held_keys().is_empty());
        d.key(20, true, 0);
        assert!(d.should_return());
    }

    #[test]
    fn submitted_editor_line_survives_immediate_switch_to_shell() {
        let mut d = Desktop::new_for_test();
        d.opened(2);
        let mut e = super::mwm::editor::Editor::default();
        for usage in [26, 44, 17, 18, 23, 8, 40] {
            super::route_key(&mut d, &mut e, usage, true, 0);
            super::route_key(&mut d, &mut e, usage, false, 0);
        }
        d.opened(0);
        let mut line = Vec::new();
        e.flush(|data| {
            line.extend_from_slice(data);
            Ok(data.len())
        })
        .unwrap();
        assert_eq!(line, b"w note\n");
        assert!(d.take_input(0).is_empty());
    }

    #[test]
    fn moving_a_window_cannot_leave_the_display() {
        let mut window = Window::new(32, 48, 640, 400);
        window.move_by(-1000, -1000, (1024, 768));
        assert_eq!((window.x, window.y), (0, 0));
        window.move_by(1000, 1000, (1024, 768));
        assert_eq!((window.x, window.y), (384, 368));
    }
}
