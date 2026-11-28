use crate::mwm_canvas::Canvas;
use absd_abi::keyboard::{Baseline, Event, Record};
use core::fmt::Write;

pub struct Operator {
    redraws: u64,
}

impl Operator {
    pub const fn new_const() -> Self {
        Self { redraws: 0 }
    }

    pub fn press(&mut self, active: bool, known: bool, record: Record) -> bool {
        if !active || !known {
            return false;
        }
        let Event::Press { usage, .. } = record.event() else {
            return false;
        };
        if !((4..=39).contains(&usage) || (44..=56).contains(&usage)) {
            return false;
        }
        let Some(next) = self.redraws.checked_add(1) else {
            return false;
        };
        self.redraws = next;
        true
    }

    pub fn redraws(&self) -> u64 {
        self.redraws
    }

    pub fn render(&self, canvas: &mut Canvas, ticks: u64, epoch: u64, held: Option<Baseline>) {
        canvas.clear(0x10);
        canvas.text_at(0, 0, b"ABSD operator", 0xe0, 0x10);
        canvas.move_to(0, 2);
        let _ = writeln!(canvas, "ticks: {ticks}");
        let _ = writeln!(canvas, "focus epoch: {epoch}");
        let _ = writeln!(canvas, "local redraws: {}", self.redraws);
        let _ = canvas.write_str("held: ");
        if let Some(held) = held {
            let _ = write!(canvas, "modifiers={:02x} keys=", held.modifiers);
            for key in held.keys {
                let _ = write!(canvas, "{key:02x}");
            }
            canvas.write_byte(b'\n');
        } else {
            let _ = canvas.write_str("unknown\n");
        }
        canvas.move_to(0, 8);
        let _ = canvas.write_str("F6 switches focus\n");
        let _ = canvas.write_str("Printable keys redraw only here.\n");
        let _ = canvas.write_str("Terminal jobs continue independently.");
    }
}
