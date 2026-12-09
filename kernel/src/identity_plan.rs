//! Permissions of the kernel's identity map of the first GiB (x86-64).
//!
//! Invariant: no supervisor mapping is both writable and executable, and
//! the only executable supervisor mappings are the kernel's own text and,
//! while an application processor is being started, the one low page that
//! holds the start-up trampoline. Every other frame, which includes every
//! frame the allocator can ever give a process, is mapped no-execute. The
//! kernel's read-only data is mapped read-only. The kernel still writes
//! user frames through this map (copies, loading, zeroing); it never
//! executes them.

pub const PRESENT: u64 = 1;
pub const WRITABLE: u64 = 1 << 1;
pub const USER: u64 = 1 << 2;
pub const HUGE: u64 = 1 << 7;
pub const NO_EXECUTE: u64 = 1 << 63;
pub const PAGE: u64 = 4096;
pub const TWO_MIB: u64 = 2 << 20;
pub const GIB: u64 = 1 << 30;
const PERMISSIONS: u64 = PRESENT | WRITABLE | NO_EXECUTE;

/// The kernel image's section bounds, page-aligned, inside the first GiB.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Image {
    text_start: u64,
    text_end: u64,
    data_start: u64,
}

/// What one directory entry (2 MiB) of the first GiB becomes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Entry {
    /// One 2 MiB leaf with these permission bits.
    Leaf(u64),
    /// A table of 512 pages, each with `Image::page`'s bits.
    Split,
}

impl Image {
    /// `text_end` is rounded up to a page. Read-only data runs from there to
    /// `data_start`. Refuses bounds that are unordered, unaligned or not
    /// wholly inside the first GiB.
    pub const fn new(text_start: u64, text_end: u64, data_start: u64) -> Option<Self> {
        let text_end = text_end.next_multiple_of(PAGE);
        if !text_start.is_multiple_of(PAGE)
            || !data_start.is_multiple_of(PAGE)
            || text_start >= text_end
            || text_end > data_start
            || data_start >= GIB
        {
            return None;
        }
        Some(Self {
            text_start,
            text_end,
            data_start,
        })
    }

    pub const fn text(&self) -> (u64, u64) {
        (self.text_start, self.text_end)
    }

    /// Permission bits of the 4 KiB page at `address`. `trampoline` is the
    /// low page that must execute while an application processor starts.
    pub const fn page(&self, address: u64, trampoline: Option<u64>) -> u64 {
        let page = address & !(PAGE - 1);
        if page >= self.text_start && page < self.text_end {
            return PRESENT;
        }
        if page >= self.text_end && page < self.data_start {
            return PRESENT | NO_EXECUTE;
        }
        if let Some(low) = trampoline
            && page == low
            && low < self.text_start
        {
            return PRESENT;
        }
        PRESENT | WRITABLE | NO_EXECUTE
    }

    /// What directory entry `index` of the first GiB becomes: one leaf when
    /// all its pages agree, a table otherwise. The entry that holds low
    /// memory is always a table, so the trampoline page can change alone.
    pub fn entry(&self, index: usize) -> Entry {
        let base = index as u64 * TWO_MIB;
        let first = self.page(base, None);
        let uniform = (1..512).all(|page| self.page(base + page * PAGE, None) == first);
        if uniform && base >= self.text_start {
            Entry::Leaf(first)
        } else {
            Entry::Split
        }
    }

    /// Whether a present supervisor leaf keeps the invariant: `bytes` at
    /// virtual `address` backed by the frames at `physical`, with permission
    /// bits `flags`. The image is judged by the frames a leaf names, not by
    /// where it maps them: no alias of text or read-only data is writable,
    /// and only text and the armed trampoline page, mapped at their own
    /// addresses, are executable. Whether a read-only leaf names only
    /// frames the kernel never needs to write is the caller's question
    /// (`kernel_map::leaf` asks the allocator).
    pub const fn sound(
        &self,
        address: u64,
        physical: u64,
        bytes: u64,
        flags: u64,
        trampoline: Option<u64>,
    ) -> bool {
        let end = physical.saturating_add(bytes);
        if flags & USER != 0 {
            return false;
        }
        // Frames no alias may write: text, read-only data, and the
        // trampoline page while it is executable.
        let image = physical < self.data_start && end > self.text_start;
        let armed = match trampoline {
            Some(low) => physical < low + PAGE && end > low,
            None => false,
        };
        if flags & WRITABLE != 0 && (image || armed) {
            return false;
        }
        if flags & NO_EXECUTE != 0 {
            return true;
        }
        if flags & WRITABLE != 0 || address != physical {
            return false;
        }
        if physical >= self.text_start && end <= self.text_end {
            return true;
        }
        match trampoline {
            Some(low) => physical == low && bytes == PAGE && low < self.text_start,
            None => false,
        }
    }
}

/// The permission bits of an entry, without its address or size bit.
pub const fn permissions(entry: u64) -> u64 {
    entry & (PERMISSIONS | USER)
}

#[cfg(test)]
mod tests {
    use super::*;

    const IMAGE: Image = Image::new(0x10_0000, 0x20_1bde, 0x2c_5000).unwrap();
    const LOW: u64 = 0x7000;

    #[test]
    fn bounds_are_validated() {
        assert_eq!(IMAGE.text(), (0x10_0000, 0x20_2000));
        assert!(Image::new(0x10_0800, 0x20_0000, 0x30_0000).is_none());
        assert!(Image::new(0x10_0000, 0x20_0000, 0x30_0800).is_none());
        assert!(Image::new(0x20_0000, 0x10_0000, 0x30_0000).is_none());
        assert!(Image::new(0x10_0000, 0x40_0000, 0x30_0000).is_none());
        assert!(Image::new(0x10_0000, 0x20_0000, GIB).is_none());
        // No read-only data at all is a valid image.
        assert!(Image::new(0x10_0000, 0x20_0000, 0x20_0000).is_some());
    }

    #[test]
    fn every_page_of_the_first_gib_keeps_the_invariant() {
        for trampoline in [None, Some(LOW)] {
            let mut executable = 0;
            for page in (0..GIB).step_by(PAGE as usize) {
                let flags = IMAGE.page(page, trampoline);
                assert_ne!(flags & PRESENT, 0);
                assert_eq!(flags & USER, 0);
                assert!(
                    flags & WRITABLE == 0 || flags & NO_EXECUTE != 0,
                    "writable and executable at {page:#x}"
                );
                assert!(
                    IMAGE.sound(page, page, PAGE, flags, trampoline),
                    "{page:#x}"
                );
                if flags & NO_EXECUTE == 0 {
                    executable += 1;
                    assert!(
                        (0x10_0000..0x20_2000).contains(&page) || Some(page) == trampoline,
                        "executable outside text at {page:#x}"
                    );
                }
            }
            let text = (0x20_2000 - 0x10_0000) / PAGE;
            assert_eq!(executable, text + u64::from(trampoline.is_some()));
        }
        assert_eq!(IMAGE.page(0x10_0000, None), PRESENT);
        assert_eq!(IMAGE.page(0x20_1fff, None), PRESENT);
        assert_eq!(IMAGE.page(0x20_2000, None), PRESENT | NO_EXECUTE);
        assert_eq!(IMAGE.page(0x2c_4fff, None), PRESENT | NO_EXECUTE);
        assert_eq!(IMAGE.page(0x2c_5000, None), PRESENT | WRITABLE | NO_EXECUTE);
        assert_eq!(IMAGE.page(0xf_f000, None), PRESENT | WRITABLE | NO_EXECUTE);
        assert_eq!(IMAGE.page(LOW, None), PRESENT | WRITABLE | NO_EXECUTE);
        assert_eq!(IMAGE.page(LOW + 0xfff, Some(LOW)), PRESENT);
        // A trampoline inside or above the image is never honoured.
        assert_eq!(
            IMAGE.page(0x40_0000, Some(0x40_0000)),
            PRESENT | WRITABLE | NO_EXECUTE
        );
    }

    #[test]
    fn directory_entries_match_their_pages() {
        let mut split = 0;
        for index in 0..512 {
            let base = index as u64 * TWO_MIB;
            match IMAGE.entry(index) {
                Entry::Leaf(flags) => {
                    for page in 0..512 {
                        assert_eq!(IMAGE.page(base + page * PAGE, None), flags);
                    }
                    assert!(IMAGE.sound(base, base, TWO_MIB, flags, None));
                    assert_ne!(index, 0);
                }
                Entry::Split => split += 1,
            }
        }
        // Low memory with the start of text, and the entry holding the end
        // of text, the read-only data and the start of data.
        assert_eq!(split, 2);
        assert_eq!(IMAGE.entry(0), Entry::Split);
        assert_eq!(IMAGE.entry(1), Entry::Split);
        assert_eq!(IMAGE.entry(2), Entry::Leaf(PRESENT | WRITABLE | NO_EXECUTE));
        // Text spanning whole entries stays a read-only executable leaf.
        let big = Image::new(0x10_0000, 0x70_0000, 0x90_0000).unwrap();
        assert_eq!(big.entry(1), Entry::Leaf(PRESENT));
        assert_eq!(big.entry(2), Entry::Leaf(PRESENT));
        assert_eq!(big.entry(3), Entry::Split);
        assert_eq!(big.entry(4), Entry::Split);
        assert_eq!(big.entry(5), Entry::Leaf(PRESENT | WRITABLE | NO_EXECUTE));
    }

    #[test]
    fn the_checker_refuses_each_unsound_leaf() {
        let rw = PRESENT | WRITABLE | NO_EXECUTE;
        let ro = PRESENT | NO_EXECUTE;
        // The landed map: writable and executable everywhere.
        assert!(!IMAGE.sound(0, 0, TWO_MIB, PRESENT | WRITABLE, None));
        assert!(!IMAGE.sound(0x10_0000, 0x10_0000, PAGE, PRESENT | WRITABLE, None));
        // Executable outside text, read-only or not.
        assert!(!IMAGE.sound(0x40_0000, 0x40_0000, PAGE, PRESENT, None));
        assert!(!IMAGE.sound(0x20_2000, 0x20_2000, PAGE, PRESENT, None));
        assert!(!IMAGE.sound(0x20_0000, 0x20_0000, TWO_MIB, PRESENT, None));
        assert!(!IMAGE.sound(LOW, LOW, PAGE, PRESENT, None));
        assert!(!IMAGE.sound(LOW + PAGE, LOW + PAGE, PAGE, PRESENT, Some(LOW)));
        assert!(!IMAGE.sound(0, 0, TWO_MIB, PRESENT, Some(LOW)));
        // An executable leaf at a text address backed by another frame, and
        // text frames executable somewhere else.
        assert!(!IMAGE.sound(0x10_0000, 0x40_0000, PAGE, PRESENT, None));
        assert!(!IMAGE.sound(0x40_0000, 0x10_0000, PAGE, PRESENT, None));
        assert!(!IMAGE.sound(LOW, 0x40_0000, PAGE, PRESENT, Some(LOW)));
        // A writable alias of text or read-only data, executable or not,
        // at its own address or another, whole or overlapping.
        assert!(!IMAGE.sound(0x10_0000, 0x10_0000, PAGE, rw, None));
        assert!(!IMAGE.sound(0x20_2000, 0x20_2000, PAGE, rw, None));
        assert!(!IMAGE.sound(0x2c_4000, 0x2c_4000, PAGE, rw, None));
        assert!(!IMAGE.sound(GIB, 0x20_2000, PAGE, rw, None));
        assert!(!IMAGE.sound(0x20_0000, 0x20_0000, TWO_MIB, rw, None));
        assert!(!IMAGE.sound(0, 0, TWO_MIB, rw, None));
        // A writable alias of the trampoline page while it is executable.
        assert!(!IMAGE.sound(LOW, LOW, PAGE, rw, Some(LOW)));
        assert!(!IMAGE.sound(GIB, LOW, PAGE, rw, Some(LOW)));
        assert!(!IMAGE.sound(0, 0, TWO_MIB, rw, Some(LOW)));
        assert!(IMAGE.sound(LOW, LOW, PAGE, rw, None));
        assert!(IMAGE.sound(LOW + PAGE, LOW + PAGE, PAGE, rw, Some(LOW)));
        // Anything user-accessible in the kernel's map.
        assert!(!IMAGE.sound(0x40_0000, 0x40_0000, PAGE, rw | USER, None));
        // Sound: text read-only executable, the armed trampoline, data,
        // read-only data read-only, read-only aliases of the image.
        assert!(IMAGE.sound(0x10_0000, 0x10_0000, PAGE, PRESENT, None));
        assert!(IMAGE.sound(LOW, LOW, PAGE, PRESENT, Some(LOW)));
        assert!(IMAGE.sound(GIB, GIB, TWO_MIB, rw, None));
        assert!(IMAGE.sound(GIB, 0x40_0000, PAGE, rw, None));
        assert!(IMAGE.sound(0x2c_5000, 0x2c_5000, PAGE, rw, None));
        assert!(IMAGE.sound(0xf_f000, 0xf_f000, PAGE, rw, None));
        assert!(IMAGE.sound(0x10_0000, 0x10_0000, PAGE, ro, None));
        assert!(IMAGE.sound(0x20_2000, 0x20_2000, PAGE, ro, None));
        assert!(IMAGE.sound(GIB, 0x10_0000, PAGE, ro, None));
        assert_eq!(permissions(0x1234_5000 | HUGE | rw | (1 << 5)), rw);
    }
}
