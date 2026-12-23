pub mod canvas;
pub mod editor;
pub mod font8x13;
#[cfg(target_os = "absd")]
pub mod manager;
pub mod scene;
pub mod terminal;

pub use canvas::{Canvas, Cell, Rect};

pub const TITLE_HEIGHT: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Window {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
    pub focused: bool,
}

impl Window {
    pub fn new(x: u32, y: u32, width: u32, height: u32) -> Self {
        Self {
            x,
            y,
            width,
            height,
            focused: false,
        }
    }

    pub fn client_cells(&self) -> (usize, usize) {
        (
            (self.width as usize / font8x13::GLYPH_WIDTH).max(1),
            ((self.height.saturating_sub(TITLE_HEIGHT as u32)) as usize / font8x13::GLYPH_HEIGHT)
                .max(1),
        )
    }

    pub fn overlaps(self, other: Self) -> bool {
        self.x < other.x.saturating_add(other.width)
            && self.y < other.y.saturating_add(other.height)
            && self.x.saturating_add(self.width) > other.x
            && self.y.saturating_add(self.height) > other.y
    }

    pub fn move_by(&mut self, dx: i32, dy: i32, screen: (u32, u32)) {
        let max_x = screen.0.saturating_sub(self.width);
        let max_y = screen.1.saturating_sub(self.height);
        self.x = (i64::from(self.x) + i64::from(dx)).clamp(0, i64::from(max_x)) as u32;
        self.y = (i64::from(self.y) + i64::from(dy)).clamp(0, i64::from(max_y)) as u32;
    }
}

pub fn draw_title(canvas: &mut Canvas, title: &[u8], focused: bool) {
    let (width, _) = canvas.pixel_size();
    let (title_color, border) = if focused {
        (canvas::rgb(0xe0), canvas::rgb(0xff))
    } else {
        (canvas::rgb(0xa0), canvas::rgb(0x38))
    };
    canvas.clear(canvas::rgb(0x10));
    canvas.fill_rect(0, 0, width as usize, TITLE_HEIGHT, canvas::rgb(0x18));
    canvas.set_colors(title_color, canvas::rgb(0x18));
    canvas.text_at(1, 0, title);
    canvas.fill_rect(0, TITLE_HEIGHT - 1, width as usize, 1, border);
    canvas.fill_rect(0, 0, 1, TITLE_HEIGHT, border);
    canvas.fill_rect(width as usize - 1, 0, 1, TITLE_HEIGHT, border);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyEvent {
    pub usage: u16,
    pub modifiers: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Policy {
    Floating,
    Monocle,
}

pub struct Desktop {
    policy: Policy,
    focus_changed: bool,
    windows: [Window; 3],
    focused: usize,
    input: [Vec<KeyEvent>; 3],
    held: Vec<u16>,
    shell_alive: bool,
    editor_alive: bool,
    hidden: [bool; 3],
    large: bool,
    operator_alive: bool,
    quit_armed: bool,
    quit_down: bool,
    should_return: bool,
    screen: (u32, u32),
}

fn editor_window(screen: (u32, u32), large: bool) -> Window {
    let width = screen.0.min(if large { 800 } else { 480 });
    let height = screen.1.min(if large { 536 } else { 276 });
    Window::new(
        screen.0.saturating_sub(width + 16),
        screen.1.saturating_sub(height + 16),
        width,
        height,
    )
}

impl Desktop {
    pub fn new(screen: (u32, u32)) -> Self {
        let terminal_width = 640.min(screen.0);
        let terminal_height = 406.min(screen.1);
        let operator_width = 320.min(screen.0);
        let operator_height = 211.min(screen.1);
        let terminal_x = 32.min(screen.0.saturating_sub(terminal_width));
        let operator_x = screen.0.saturating_sub(operator_width + 16);
        let terminal_y = 48.min(screen.1.saturating_sub(terminal_height));
        let operator_y = 48.min(screen.1.saturating_sub(operator_height));
        let mut windows = [
            Window::new(terminal_x, terminal_y, terminal_width, terminal_height),
            Window::new(operator_x, operator_y, operator_width, operator_height),
            editor_window(screen, false),
        ];
        windows[0].focused = true;
        Self {
            policy: Policy::Floating,
            focus_changed: false,
            windows,
            focused: 0,
            input: Default::default(),
            hidden: [false; 3],
            editor_alive: false,
            large: false,
            held: Vec::new(),
            shell_alive: true,
            operator_alive: true,
            quit_armed: false,
            quit_down: false,
            should_return: false,
            screen,
        }
    }

    pub fn new_for_test() -> Self {
        Self::new((1024, 768))
    }

    pub fn focused(&self) -> usize {
        self.focused
    }

    pub fn window(&self, index: usize) -> Window {
        let mut window = self.windows[index];
        if self.policy == Policy::Monocle {
            window.x = self.screen.0.saturating_sub(window.width) / 2;
            window.y = self.screen.1.saturating_sub(window.height) / 2;
        }
        window
    }

    pub fn visible(&self, index: usize) -> bool {
        (index == 0 || self.running(index))
            && !self.hidden[index]
            && (self.policy == Policy::Floating || self.focused == index)
    }

    pub fn running(&self, index: usize) -> bool {
        [self.shell_alive, self.operator_alive, self.editor_alive][index]
    }

    pub fn status(&self, index: usize) -> &'static str {
        if !self.running(index) {
            "closed"
        } else if self.hidden[index] {
            "hidden"
        } else if index == self.focused {
            "active"
        } else {
            "running"
        }
    }

    pub fn quit_hint(&self) -> &'static str {
        if !self.editor_alive {
            "q   End session and shell"
        } else if self.quit_armed {
            "q   Discard editor changes and quit"
        } else {
            "Close ed before quitting (q shows ed)"
        }
    }

    pub fn retire_scene(&mut self) {
        self.quit_armed = false;
        self.quit_down = false;
        self.hidden = [true, false, true];
        self.focus(1);
    }

    pub fn opened(&mut self, index: usize) {
        match index {
            0 => self.shell_alive = true,
            2 => self.editor_alive = true,
            _ => {}
        }
        self.hidden[index] = false;
        self.focus(index);
    }

    pub fn editor_exited(&mut self) {
        self.editor_alive = false;
        self.quit_armed = false;
        self.quit_down = false;
        self.input[2].clear();
        if self.focused == 2 {
            self.focus(1);
        }
    }

    // The operator always remains available to restore hidden clients.
    fn cycle(&mut self) {
        for step in 1..=3 {
            let next = (self.focused + step) % 3;
            if self.running(next) && !self.hidden[next] {
                if next != self.focused {
                    self.focus(next);
                }
                break;
            }
        }
    }

    pub fn policy(&self) -> Policy {
        self.policy
    }

    pub fn take_focus_change(&mut self) -> bool {
        std::mem::take(&mut self.focus_changed)
    }

    fn focus(&mut self, target: usize) {
        self.focused = target;
        self.focus_changed = true;
        for (index, window) in self.windows.iter_mut().enumerate() {
            window.focused = target == index;
            self.input[index].clear();
        }
        self.held.clear();
    }

    pub fn input_for(&self, index: usize) -> &[KeyEvent] {
        &self.input[index]
    }

    pub fn take_input(&mut self, index: usize) -> Vec<KeyEvent> {
        std::mem::take(&mut self.input[index])
    }

    pub fn held_keys(&self) -> &[u16] {
        &self.held
    }

    pub fn operator_running(&self) -> bool {
        self.operator_alive
    }

    pub fn shell_running(&self) -> bool {
        self.shell_alive
    }

    pub fn should_return(&self) -> bool {
        self.should_return
    }

    pub fn shell_exited(&mut self, _status: i32) {
        self.shell_alive = false;
        self.input[0].clear();
        if self.focused == 0 {
            self.focus(1);
        }
    }

    pub fn key(&mut self, usage: u16, pressed: bool, modifiers: u8) {
        if pressed && usage == 0x3d {
            if self.focused != 1 {
                self.hidden[self.focused] = true;
                self.focus(1);
            }
            return;
        }
        if pressed && usage == 0x3e {
            self.focus(1);
            return;
        }
        if pressed && usage == 0x41 && self.focused == 2 {
            self.large = !self.large;
            let old = self.windows[2];
            let mut new = editor_window(self.screen, self.large);
            new.focused = true;
            new.x = old.x.min(self.screen.0 - new.width);
            new.y = old.y.min(self.screen.1 - new.height);
            self.windows[2] = new;
            return;
        }
        if usage == 0x3f {
            if pressed {
                self.cycle();
            }
            return;
        }
        if usage == 0x40 {
            if pressed {
                self.policy = match self.policy {
                    Policy::Floating => Policy::Monocle,
                    Policy::Monocle => Policy::Floating,
                };
            }
            return;
        }
        if pressed && modifiers & 0x11 != 0 && modifiers & 0x44 != 0 {
            let (dx, dy) = match usage {
                0x4f => (16, 0),
                0x50 => (-16, 0),
                0x51 => (0, 16),
                0x52 => (0, -16),
                _ => (0, 0),
            };
            if self.policy == Policy::Floating && (dx != 0 || dy != 0) {
                self.windows[self.focused].move_by(dx, dy, self.screen);
            }
            return;
        }
        if usage == 20 && !pressed {
            self.quit_down = false;
        }
        if pressed && self.focused == 1 && usage == 20 {
            if self.editor_alive && !self.quit_armed {
                self.quit_armed = true;
                self.quit_down = true;
                self.opened(2);
                return;
            }
            if !self.editor_alive || (self.quit_armed && !self.quit_down) {
                self.quit_armed = false;
                self.should_return = true;
                self.operator_alive = false;
            }
            return;
        }
        if pressed && self.focused == 2 {
            self.quit_armed = false;
            self.quit_down = false;
        }
        if pressed {
            self.input[self.focused].push(KeyEvent { usage, modifiers });
            if !self.held.contains(&usage) {
                self.held.push(usage);
            }
        } else {
            self.held.retain(|held| *held != usage);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_switcher_hides_restores_and_preserves_editor() {
        let mut d = Desktop::new_for_test();
        d.opened(2);
        d.key(0x3d, true, 0);
        assert_eq!(d.status(2), "hidden");
        assert!(!d.visible(2));
        assert_eq!(d.focused(), 1);
        d.key(0x3f, true, 0);
        assert_eq!(d.focused(), 0);
        d.key(0x3e, true, 0);
        d.key(20, true, 0);
        assert!(d.visible(2));
        assert_eq!(d.focused(), 2);
        assert!(!d.should_return());
        let before = d.window(2);
        d.key(0x41, true, 0);
        let after = d.window(2);
        assert!(after.width > before.width && after.height > before.height);
        assert!(after.x + after.width <= 1024 && after.y + after.height <= 768);
        assert!(after.overlaps(d.window(0)));
    }

    #[test]
    fn replacing_the_scene_cancels_discard_confirmation() {
        let mut d = Desktop::new_for_test();
        d.opened(2);
        d.key(0x3e, true, 0);
        d.key(20, true, 0);
        d.key(20, false, 0);
        assert_eq!(d.focused(), 2);

        assert!(d.quit_hint().contains("Discard"));
        d.retire_scene();
        assert_eq!(d.focused(), 1);
        assert!(d.quit_hint().contains("q shows ed"));
        d.key(20, true, 0);
        assert!(!d.should_return());
        assert_eq!(d.focused(), 2);

        d.key(20, false, 0);
        d.key(0x3e, true, 0);
        d.key(20, true, 0);
        assert!(d.should_return());
    }

    #[test]
    fn second_operator_quit_ends_session_with_unresponsive_editor() {
        let mut d = Desktop::new_for_test();
        d.opened(2);
        d.key(0x3e, true, 0);
        d.key(20, true, 0);
        assert_eq!(d.focused(), 2);
        assert!(!d.should_return());
        d.key(0x3e, true, 0);
        d.key(20, true, 0);
        assert!(!d.should_return());
        d.key(20, true, 0);
        assert!(!d.should_return());
        d.key(20, false, 0);
        d.key(20, true, 0);
        assert!(d.should_return());

        let mut d = Desktop::new_for_test();
        d.opened(2);
        d.key(0x3e, true, 0);
        d.key(20, true, 0);
        d.key(4, true, 0);
        d.key(0x3e, true, 0);
        d.key(20, true, 0);
        assert_eq!(d.focused(), 2);
        assert!(!d.should_return());
    }

    #[test]
    fn unrelated_exit_does_not_steal_focus_or_replay_input() {
        let mut d = Desktop::new_for_test();
        d.opened(2);
        d.key(4, true, 0);
        d.shell_exited(1);
        assert_eq!(d.focused(), 2);
        assert_eq!(d.input_for(2).len(), 1);
        d.editor_exited();
        assert_eq!(d.focused(), 1);
        assert!(!d.visible(2));
        d.opened(0);
        d.opened(2);
        assert!(d.held_keys().is_empty() && d.input_for(2).is_empty());
        d.key(0x40, true, 0);
        d.key(0x3f, true, 0);
        d.editor_exited();
        assert_eq!(d.focused(), 0);
        assert!(d.visible(0));
    }
}
