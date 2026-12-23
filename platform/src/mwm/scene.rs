//! Private MWM display lists. A fresh pipe pair is the authority to propose
//! one plan for each submitted scene. Pixels and child handles stay local.
use super::Window;

pub const SIZE: usize = 72;
const HEADER: usize = 20;
pub type Frame = [u8; SIZE];
pub type Reply = [u8; 24];

pub fn frame(
    epoch: u64,
    seq: u64,
    visible: u8,
    dirty: u8,
    focus: usize,
    full: bool,
    windows: [Window; 3],
) -> Frame {
    let mut f = [0; SIZE];
    f[..4].copy_from_slice(b"MWM0");
    f[4..12].copy_from_slice(&epoch.to_le_bytes());
    f[12..20].copy_from_slice(&seq.to_le_bytes());
    f[20..24].copy_from_slice(&[visible, dirty, focus as u8, full as u8]);
    for (chunk, w) in f[24..].chunks_exact_mut(16).zip(windows) {
        for (field, n) in chunk.chunks_exact_mut(4).zip([w.x, w.y, w.width, w.height]) {
            field.copy_from_slice(&n.to_le_bytes());
        }
    }
    f
}

fn compose(f: &Frame) -> Option<Reply> {
    let [visible, dirty, focus, full] = f[20..24].try_into().ok()?;
    if visible > 7 || dirty > 7 || focus >= 3 || visible & (1 << focus) == 0 || full > 1 {
        return None;
    }
    let mut reply = [0; 24];
    reply[..HEADER].copy_from_slice(&f[..HEADER]);
    let mut n = 0;
    let mut damaged = Vec::new();
    for i in (0..3).filter(|i| *i != focus).chain([focus]) {
        if visible & (1 << i) == 0 {
            continue;
        }
        let at = 24 + 16 * i as usize;
        let field = |j: usize| u32::from_le_bytes(f[at + j..at + j + 4].try_into().unwrap());
        let w = Window::new(field(0), field(4), field(8), field(12));
        w.x.checked_add(w.width)?;
        w.y.checked_add(w.height)?;
        let all = full != 0 || damaged.iter().any(|o| w.overlaps(*o));
        if all || dirty & (1 << i) != 0 {
            reply[21 + n] = i | if all { 0x80 } else { 0 };
            n += 1;
            damaged.push(w);
        }
    }
    reply[20] = n as u8;
    Some(reply)
}

pub fn accept(f: &Frame, reply: &[u8]) -> Option<Vec<(usize, bool)>> {
    let expected = compose(f)?;
    if f[22] >= 3
        || reply.len() != 24
        || reply[..HEADER] != f[..HEADER]
        || reply[20] > 3
        || reply != expected.as_slice()
    {
        return None;
    }
    let mut seen = 0;
    let mut plan = vec![];
    for &v in &reply[21..21 + reply[20] as usize] {
        let index = v & 0x7f;
        if index >= 3
            || (seen & (1 << index)) != 0
            || f[20] & (1 << index) == 0
            || seen & (1 << f[22]) != 0
        {
            return None;
        }
        if f[23] != 0 && v & 0x80 == 0 {
            return None;
        }
        seen |= 1 << index;
        plan.push((index as usize, v & 0x80 != 0));
    }
    let needed = if f[23] != 0 { f[20] } else { f[20] & f[21] };
    (seen & needed == needed).then_some(plan)
}

pub fn worker(mut input: impl std::io::Read, mut output: impl std::io::Write) -> Option<()> {
    let mut generation = None;
    let mut seq = 0u64;
    loop {
        let mut f = [0; SIZE];
        if input.read(&mut f[..1]).ok()? == 0 {
            return Some(());
        }
        input.read_exact(&mut f[1..]).ok()?;
        let epoch = u64::from_le_bytes(f[4..12].try_into().ok()?);
        seq = seq.checked_add(1)?;
        if &f[..4] != b"MWM0"
            || epoch == 0
            || *generation.get_or_insert(epoch) != epoch
            || f[12..20] != seq.to_le_bytes()
        {
            return None;
        }
        output.write_all(&compose(&f)?).ok()?;
        output.flush().ok()?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn partial_stale_duplicate_and_hidden_are_refused() {
        let windows = [Window::new(0, 0, 10, 10); 3];
        let first = frame(1, 1, 7, 1, 2, false, windows);
        let mut bytes = vec![];
        assert_eq!(worker(&first[..], &mut bytes), Some(()));
        assert_eq!(
            accept(&first, &bytes),
            Some(vec![(0, false), (1, true), (2, true)])
        );
        for i in 0..24 {
            assert!(accept(&first, &bytes[..i]).is_none())
        }
        for f in [
            frame(2, 1, 7, 1, 2, false, windows),
            frame(1, 2, 7, 1, 2, false, windows),
            frame(1, 1, 6, 1, 2, false, windows),
        ] {
            assert!(accept(&f, &bytes).is_none());
        }
        let mut out = vec![];
        assert_eq!(worker(&[first, first].concat()[..], &mut out), None);
        assert_eq!(bytes, out);
        assert_eq!(worker(&first[..40], &mut out), None);
        assert_eq!(bytes, out);
        bytes[22] = 0;
        assert!(accept(&first, &bytes).is_none());
    }

    #[test]
    fn reply_must_preserve_overlap_repaints_and_stacking_order() {
        let windows = [Window::new(0, 0, 10, 10); 3];
        let frame = frame(1, 1, 7, 1, 2, false, windows);
        let mut incomplete = [0; 24];
        incomplete[..HEADER].copy_from_slice(&frame[..HEADER]);
        incomplete[20] = 1;
        incomplete[21] = 0;
        assert!(accept(&frame, &incomplete).is_none());

        let mut reordered = [0; 24];
        reordered[..HEADER].copy_from_slice(&frame[..HEADER]);
        reordered[20] = 3;
        reordered[21..24].copy_from_slice(&[0x82, 0, 0x81]);
        assert!(accept(&frame, &reordered).is_none());
    }
}

#[derive(Default)]
pub struct Fence {
    down: Vec<u16>,
    ready: bool,
    armed: bool,
}
impl Fence {
    pub fn observe(&mut self, key: u16, pressed: bool) {
        if !pressed {
            self.down.retain(|v| *v != key)
        } else if !self.down.contains(&key) {
            self.down.push(key)
        }
    }
    pub fn reset(&mut self) {
        self.ready = false;
        self.armed = false
    }
    pub fn empty(&mut self) {
        if self.down.is_empty() {
            self.ready = true
        }
    }
    pub fn recover(&mut self, key: u16, pressed: bool, mods: u8) -> bool {
        let fresh = self.down.is_empty();
        self.observe(key, pressed);
        if key != 0x42 || mods != 0 {
            self.reset();
            return false;
        }
        if pressed {
            if fresh {
                self.armed = self.ready
            }
            return false;
        }
        let resume = self.armed && self.down.is_empty();
        self.reset();
        resume
    }
}
#[test]
fn recovery_needs_fresh_input_and_explicit_refocus() {
    let mut d = super::Desktop::new((1024, 768));
    d.opened(2);
    d.key(4, true, 0);
    d.retire_scene();
    assert_eq!(d.focused(), 1);
    assert!(d.held_keys().is_empty() && d.take_input(2).is_empty());
    assert!(d.running(2) && !d.visible(2) && !d.visible(0));
    let mut f = Fence::default();
    f.observe(4, true);
    f.reset();
    for (key, pressed) in [
        (0x42, true),
        (0x42, false),
        (4, false),
        (0x42, true),
        (0x42, false),
    ] {
        assert!(!f.recover(key, pressed, 0));
    }
    f.empty();
    assert!(!f.recover(0x42, true, 0));
    assert!(f.recover(0x42, false, 0));
    d.opened(2);
    assert!(d.visible(2));
}
