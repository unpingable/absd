/// Write only the visible bytes of one row of a linear framebuffer.
pub(super) fn write_row(destination: &mut [u8], source: &[u8]) {
    assert_eq!(destination.len(), source.len());
    // The kernel's normal memcpy uses REP MOVSB. A linear framebuffer can
    // take aligned 64-bit stores, which reduces uncached write transactions.
    // All u64 bit patterns are valid and the middle of the split is aligned.
    let (head, words, tail) = unsafe { destination.align_to_mut::<u64>() };
    let (first, rest) = source.split_at(head.len());
    let (middle, last) = rest.split_at(size_of_val(words));
    for (pixel_byte, &byte) in head.iter_mut().zip(first) {
        unsafe { core::ptr::write_volatile(pixel_byte, byte) };
    }
    for (pixel_word, &bytes) in words.iter_mut().zip(middle.as_chunks::<8>().0) {
        unsafe { core::ptr::write_volatile(pixel_word, u64::from_ne_bytes(bytes)) };
    }
    for (pixel_byte, &byte) in tail.iter_mut().zip(last) {
        unsafe { core::ptr::write_volatile(pixel_byte, byte) };
    }
}

#[cfg(test)]
mod tests {
    use super::write_row;

    #[test]
    fn write_row_keeps_neighbors_and_padding() {
        #[repr(align(8))]
        struct Aligned([u8; 80]);

        let source: [u8; 48] = core::array::from_fn(|index| index as u8);
        for start in 8..16 {
            for length in 0..=32 {
                let mut framebuffer = Aligned([0xff; 80]);
                let mut expected = framebuffer.0;
                let row = start..start + length;
                let payload = &source[3..3 + length];
                expected[row.clone()].copy_from_slice(payload);
                write_row(&mut framebuffer.0[row], payload);
                assert_eq!(framebuffer.0, expected, "row start={start} len={length}");
            }
        }
    }
    /// Mirrors write_rect's row walk: odd bpp, odd widths, pitches that are
    /// not multiples of 8 and a framebuffer base that is not 8-byte aligned.
    #[test]
    fn rect_rows_odd_geometry_keep_padding() {
        #[repr(align(8))]
        struct Aligned([u8; 1024]);
        for base in 0..8usize {
            for bpp in [1usize, 2, 3, 4] {
                for fb_pitch in [bpp * 13, bpp * 13 + 1, bpp * 13 + 5, 64, 67] {
                    for x in 0..3usize {
                        for width in 0..=(fb_pitch / bpp - x).min(11) {
                            let height = 5usize;
                            let src_pitch = width * bpp + 3;
                            let payload: [u8; 256] =
                                core::array::from_fn(|i| (i as u8).wrapping_mul(7) ^ 0x5a);
                            let mut fb = Aligned([0xa5; 1024]);
                            let mut expected = fb.0;
                            let total = fb_pitch * 8;
                            let frame = &mut fb.0[base..base + total];
                            let exp = &mut expected[base..base + total];
                            for row in 0..height {
                                let d = (1 + row) * fb_pitch + x * bpp;
                                let s = row * src_pitch;
                                let n = width * bpp;
                                exp[d..d + n].copy_from_slice(&payload[s..s + n]);
                                write_row(&mut frame[d..d + n], &payload[s..s + n]);
                            }
                            assert_eq!(
                                fb.0, expected,
                                "base={base} bpp={bpp} pitch={fb_pitch} x={x} w={width}"
                            );
                        }
                    }
                }
            }
        }
    }
}
