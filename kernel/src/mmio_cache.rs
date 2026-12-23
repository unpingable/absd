const WRITE_THROUGH: u64 = 1 << 3;
const CACHE_DISABLE: u64 = 1 << 4;
// On a 2 MiB leaf bit 7 selects the page size. PAT is bit 12.
const HUGE_PAT: u64 = 1 << 12;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Cache {
    /// Strong uncacheable, for device registers.
    Uncached,
    /// Uncacheable unless firmware supplies a write-combining MTRR.
    UncachedMinus,
    /// PAT-backed write combining for linear framebuffers.
    WriteCombining,
}

impl Cache {
    pub(super) fn framebuffer(pat_supported: bool) -> Self {
        if pat_supported {
            Self::WriteCombining
        } else {
            Self::UncachedMinus
        }
    }

    pub(super) const fn large_page_bits(self) -> u64 {
        match self {
            Self::Uncached => CACHE_DISABLE | WRITE_THROUGH,
            Self::UncachedMinus => CACHE_DISABLE,
            Self::WriteCombining => HUGE_PAT | CACHE_DISABLE | WRITE_THROUGH,
        }
    }
}

/// Set the desktop framebuffer's reserved slot 7 to WC, preserving slots 0–6.
pub(super) const fn pat_with_write_combining(pat: u64) -> u64 {
    (pat & !(0xff << 56)) | (0x01 << 56)
}

#[cfg(test)]
mod tests {
    use super::{Cache, pat_with_write_combining};

    #[test]
    fn framebuffer_large_page_selects_pat_wc() {
        let initial_pat: u64 = 0x0007_0406_0007_0406;
        let pat = pat_with_write_combining(initial_pat).to_le_bytes();
        assert_eq!(&pat[..7], &initial_pat.to_le_bytes()[..7]);

        // Decode independently using the architectural order PAT:PCD:PWT.
        let index = |bits: u64| ((bits >> 10 & 4) | (bits >> 3 & 3)) as usize;
        let framebuffer = index(Cache::framebuffer(true).large_page_bits());
        assert_eq!((framebuffer, pat[framebuffer]), (7, 0x01));

        let legacy = Cache::framebuffer(false).large_page_bits();
        assert_eq!(legacy, 1 << 4);
        assert_eq!((index(legacy), pat[index(legacy)]), (2, 0x07));
        let registers = index(Cache::Uncached.large_page_bits());
        assert_eq!((registers, pat[registers]), (3, 0x00));
    }
}
