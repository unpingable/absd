const BLOCK_SECTOR_BYTES: usize = 512;
const MAX_TRANSFER_SECTORS: usize = 8;
const MAX_READ_SECTORS: usize = 128;
const ERROR_INVALID: i64 = -22;
const ERROR_RIGHTS: i64 = -13;
const ERROR_IO: i64 = -5;
const ERROR_BLOCK_WRITE_UNCERTAIN: i64 = -117;

type BlockId = ();
mod block { pub use super::BlockError; }
struct Device { backend: Backend }
static DISPATCHES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
use std::sync::atomic::Ordering::Relaxed;

mod contain { pub fn poll() {} }
mod hda { pub fn service() {} }

fn long_read_refused(_: Backend) {}

fn check_span_for_guarded(
    _: BlockId, lba: u64, sectors: usize, _: Option<&mut ahci_block::InstallerGuard<'_>>,
) -> Result<(Device, u64), BlockError> {
    if lba.checked_add(sectors as u64).is_none_or(|end| end > 1024) {
        return Err(BlockError::OutOfRange);
    }
    Ok((Device { backend: Backend::Nvme }, lba))
}

fn check_installer_dispatch(
    _: Backend, _: Option<&mut ahci_block::InstallerGuard<'_>>,
) -> Result<(), BlockError> { Ok(()) }

mod nvme {
    pub fn read_sectors(lba: u64, buffer: &mut [u8]) -> Result<(), super::BlockError> {
        super::DISPATCHES.fetch_add(1, super::Relaxed);
        if lba == 512 { return Err(super::BlockError::Device); }
        buffer.fill(93);
        Ok(())
    }
}

mod ata {
    pub fn long_reads() -> bool { true }
    pub use super::nvme::read_sectors;
}

mod ahci_block {
    pub struct InstallerGuard<'a>(core::marker::PhantomData<&'a mut ()>);
    pub fn read_sectors_guarded(
        lba: u64, buffer: &mut [u8], _: Option<&mut InstallerGuard<'_>>,
    ) -> Result<(), super::BlockError> { super::nvme::read_sectors(lba, buffer) }
}

mod ram_block {
    pub fn read(_: &mut [u8], lba: u64, buffer: &mut [u8]) -> Result<(), super::BlockError> {
        super::nvme::read_sectors(lba, buffer)
    }
}

mod virtio_blk_pci { pub use super::nvme::read_sectors; }
fn ram_image() -> &'static mut [u8] { panic!("unexpected RAM path") }
fn nvme_error(error: BlockError) -> BlockError { error }
fn ahci_error(error: BlockError) -> BlockError { error }
fn ram_error(error: BlockError) -> BlockError { error }
fn virtio_error(error: BlockError) -> BlockError { error }

#[test]
fn accounts_for_negotiation_without_hiding_failures() {
    let mut buffer = [0; MAX_READ_SECTORS * BLOCK_SECTOR_BYTES];

    for sectors in [128, 64, 32, 16] {
        let request = &mut buffer[..sectors * BLOCK_SECTOR_BYTES];
        let refusal = read_sectors_for_guarded((), 0, request, None).unwrap_err();
        assert_eq!(block_error(refusal), ERROR_INVALID);
        assert!(request.iter().all(|&byte| byte == 0));
    }
    assert_eq!(DISPATCHES.load(Relaxed), 0);
    assert_eq!(stats().errors, 0, "capacity negotiation is not a block error");
    assert!(format!("{:?}", stats()).contains("long_read_refusals: 4,"));

    let run = &mut buffer[..MAX_TRANSFER_SECTORS * BLOCK_SECTOR_BYTES];
    assert_eq!(read_sectors_for_guarded((), 0, run, None), Ok(()));
    assert!(run.iter().all(|&byte| byte == 93));
    assert_eq!(stats().reads, 1);

    assert_eq!(read_sectors_for_guarded((), 512, run, None), Err(BlockError::Device));
    assert_eq!(DISPATCHES.load(Relaxed), 2);
    assert_eq!(stats().errors, 1);

    let straddling = &mut buffer[..16 * BLOCK_SECTOR_BYTES];
    assert_eq!(read_sectors_for_guarded((), 1020, straddling, None), Err(BlockError::OutOfRange));
    assert_eq!(DISPATCHES.load(Relaxed), 2);
    assert_eq!(stats().errors, 2);
    let summary = format!("{:?}", stats());
    assert!(summary.contains("long_read_refusals: 4,"));
    assert!(summary.contains("first_error: Some(Device)"));
}
