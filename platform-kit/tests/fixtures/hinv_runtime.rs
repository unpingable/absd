//! Only syscall-facing observations are substituted; CLI and parsing are real.
#[path = "../../runtime/src/kernel_log_wire.rs"]
pub mod kernel_log_wire;
pub fn link_anchor() {}
pub fn boot_id() -> Result<[u8; 16], i64> {
    Ok([1; 16])
}
pub struct FrameStats {
    pub free_frames: u64,
    pub allocated_frames: u64,
    pub allocation_limit: Option<u64>,
    pub frame_bytes: u64,
}
pub fn frame_stats() -> Result<FrameStats, i64> {
    note("memory");
    assert_ne!(scenario(), "no-inspection");
    Ok(FrameStats {
        free_frames: 256,
        allocated_frames: 768,
        allocation_limit: Some(800),
        frame_bytes: 4096,
    })
}
fn scenario() -> String {
    std::env::var("HINV_SCENARIO").unwrap_or_default()
}
fn note(name: &str) {
    if let Some(path) = std::env::var_os("HINV_TRACE") {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        writeln!(f, "{name}").unwrap();
    }
}
pub mod kernel_log {
    pub use super::kernel_log_wire::*;
    pub fn read(cursor: &mut Cursor) -> Result<Read, i64> {
        super::note("history");
        let mode = super::scenario();
        assert_ne!(mode, "no-inspection");
        match mode.as_str() {
            "denied" => return Err(-1),
            "unsupported" => return Err(-38),
            "busy" => return Err(-11),
            _ => {}
        }
        let mut rows: Vec<(&[u8], &[u8])> = vec![
            (b"NVME", b"NVME CONTROLLER pci=00:04.0 vendor=1b36 device=0010 version=00010400 vwc=1 serial=DEMO model=Pretend disk"),
            (b"BLOCK", b"BLOCK BACKEND nvme access=read-only"),
            (b"FRAMEBUFFER", b"FRAMEBUFFER CONSOLE OK width=800 height=600 pitch=3200 bpp=32 rgb=16:8,8:8,0:8 columns=100 rows=37 scale=1 probe_row=0 cells=20 address=00000000fd000000"),
        ];
        if mode == "injection" {
            rows[0].1 = b"NVME CONTROLLER pci=00:04.0 vendor=1b36 device=0010 version=00010400 vwc=1 serial=DEMO model=Bad\x1b[2J\nFORGED";
        }
        if mode == "missing" {
            rows.clear();
        }
        if mode == "malformed" {
            rows[2].1 = b"FRAMEBUFFER CONSOLE OK width=800 height=600";
        }
        if mode == "wrong-source" {
            rows[2].0 = b"fsd";
        }
        let seq = cursor.0.max(1);
        let end = if mode == "growth" && seq == 1 {
            3
        } else {
            rows.len() as u64 + 1
        };
        let oldest = if mode == "loss" { 20 } else { 1 };
        let index = if mode == "loss" {
            cursor.0.saturating_sub(20) as usize
        } else {
            (seq - 1) as usize
        };
        let record = rows.get(index).map(|(source, text)| {
            let mut r = Record {
                sequence: if mode == "loss" {
                    index as u64 + 20
                } else {
                    seq
                },
                ticks: Some(12),
                severity: 6,
                flags: 8,
                source: [0; 16],
                source_len: source.len(),
                message: [0; 480],
                len: text.len(),
            };
            r.source[..source.len()].copy_from_slice(source);
            r.message[..text.len()].copy_from_slice(text);
            if index == 2 {
                r.flags |= match mode.as_str() {
                    "damaged" => LOSS,
                    "truncated" => TRUNCATED,
                    "partial" => PARTIAL,
                    _ => 0,
                };
            }
            r
        });
        let next = record
            .as_ref()
            .map_or(if mode == "loss" { 23 } else { end }, |r| r.sequence + 1);
        cursor.0 = next;
        Ok(Read {
            record,
            next,
            oldest,
            end: if mode == "loss" { 23 } else { end },
            lost: if mode == "loss" && index == 0 { 19 } else { 0 },
            producer_dropped: if mode == "loss" { 3 } else { 0 },
        })
    }
}
