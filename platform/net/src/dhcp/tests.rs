use super::*;
use alloc::{vec, vec::Vec};
const MAC: [u8; 6] = [0x52, 0x54, 0, 0x12, 0x34, 0x56];
const XID: u32 = 0x12345678;
fn fix_lengths(frame: &mut [u8]) {
    let ip = (frame.len() - 14) as u16;
    let udp = (frame.len() - 34) as u16;
    frame[16..18].copy_from_slice(&ip.to_be_bytes());
    frame[38..40].copy_from_slice(&udp.to_be_bytes());
    frame[24..26].fill(0);
    let mut checksum = sum(&frame[14..34]);
    while checksum > 0xffff {
        checksum = (checksum & 0xffff) + (checksum >> 16);
    }
    frame[24..26].copy_from_slice(&(!(checksum as u16)).to_be_bytes());
}
fn reply(kind: u8) -> Vec<u8> {
    let p = Policy::fixture();
    let mut f = vec![0; 282];
    f[..6].copy_from_slice(&MAC);
    f[6..12].copy_from_slice(&p.server_mac);
    f[12..15].copy_from_slice(&[8, 0, 0x45]);
    f[22..24].copy_from_slice(&[64, 17]);
    f[26..30].copy_from_slice(&p.server);
    f[30..34].copy_from_slice(&p.address);
    f[34..38].copy_from_slice(&[0, 67, 0, 68]);
    f[42..46].copy_from_slice(&[2, 1, 6, 0]);
    f[46..50].copy_from_slice(&XID.to_be_bytes());
    if kind != 6 {
        f[58..62].copy_from_slice(&p.address);
    }
    f[70..76].copy_from_slice(&MAC);
    f[278..282].copy_from_slice(&[99, 130, 83, 99]);
    f.extend_from_slice(&[53, 1, kind, 54, 4]);
    f.extend_from_slice(&p.server);
    for (code, bytes) in [
        (1, p.mask),
        (3, p.server),
        (6, p.server),
        (51, 120u32.to_be_bytes()),
        (58, 60u32.to_be_bytes()),
        (59, 105u32.to_be_bytes()),
    ] {
        f.extend_from_slice(&[code, 4]);
        f.extend_from_slice(&bytes);
    }
    f.push(255);
    fix_lengths(&mut f);
    f
}
#[test]
fn managed_option_tail_duplicate_overload_and_dns_list() {
    for tail in [
        &[99, 4, 0][..],
        &[54, 4, 192, 0, 2, 1, 255],
        &[52, 1, 1, 255],
        &[6, 8, 192, 0, 2, 1, 192, 0, 2, 2, 255],
    ] {
        let mut f = reply(5);
        if tail[0] == 6 {
            // Remove the existing DNS field, then supply a valid address list.
            let at = 282 + 3 + 6 + 6 + 6;
            f.drain(at..at + 6);
        }
        f.pop();
        f.extend_from_slice(tail);
        fix_lengths(&mut f);
        if tail[0] == 6 {
            assert!(parse_message(&f, true, Policy::fixture(), MAC, true).is_ok());
            continue;
        }
        assert_eq!(
            parse_message(&f, true, Policy::fixture(), MAC, true).err(),
            Some(Error::Malformed)
        );
    }
    let mut trailing = reply(5);
    trailing.push(1);
    fix_lengths(&mut trailing);
    assert_eq!(
        parse_message(&trailing, true, Policy::fixture(), MAC, true).err(),
        Some(Error::Malformed)
    );
}
#[test]
fn frame_lengths_fragments_checksums_cookie_mac_and_server_are_checked() {
    for at in [0, 6, 16, 20, 24, 26, 34, 38, 43, 44, 66, 70, 278] {
        let mut f = reply(5);
        f[at] ^= 1;
        assert!(
            parse_message(&f, true, Policy::fixture(), MAC, true).is_err(),
            "byte {at}"
        );
    }
    for n in [0, 13, 33, 41, 281] {
        assert!(parse_message(&reply(5)[..n], true, Policy::fixture(), MAC, true).is_err());
    }
    let mut checksum = reply(5);
    checksum[40..42].copy_from_slice(&1u16.to_be_bytes());
    assert_eq!(
        parse_message(&checksum, true, Policy::fixture(), MAC, true).err(),
        Some(Error::Malformed)
    );
}
