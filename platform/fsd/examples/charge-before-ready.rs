//! Stopped, disposable matrix fixture. Run the matching release's admission
//! and charge, then leave before the worker publishes its readiness fact.
use absd_fs::{Device, Error, Fs, SECTOR};
use absd_fsd::{recovery, release, write_guard};
use std::fs::{File, OpenOptions};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};

struct Region(File, u64, u64);
impl Device for Region {
    fn sectors(&self) -> u64 {
        self.2
    }
    fn read(&mut self, n: u64, data: &mut [u8; SECTOR]) -> Result<(), Error> {
        assert!(n < self.2);
        self.0
            .read_exact_at(data, (self.1 + n) * SECTOR as u64)
            .unwrap();
        Ok(())
    }
    fn write(&mut self, n: u64, data: &[u8; SECTOR]) -> Result<(), Error> {
        assert!(n < self.2);
        self.0
            .write_all_at(data, (self.1 + n) * SECTOR as u64)
            .unwrap();
        Ok(())
    }
    fn flush(&mut self) -> Result<(), Error> {
        self.0.sync_data().unwrap();
        Ok(())
    }
}
fn main() {
    let mut args = std::env::args().skip(1);
    let path = args.next().unwrap();
    let first: u64 = args.next().unwrap().parse().unwrap();
    let sectors: u64 = args.next().unwrap().parse().unwrap();
    let record = absd_release::parse(&std::fs::read(args.next().unwrap()).unwrap()).unwrap();
    let id: [u8; 32] = args.next().unwrap().into_bytes().try_into().unwrap();
    assert!(id.iter().all(u8::is_ascii_hexdigit));
    assert!(args.next().is_none());
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(0o400000)
        .open(path)
        .unwrap(); // Linux O_NOFOLLOW
    let meta = file.metadata().unwrap();
    assert!(meta.is_file() && meta.nlink() == 1);
    assert!(first.checked_add(sectors).unwrap() <= meta.len() / SECTOR as u64);
    let mut reader = Fs::mount(Region(file, first, sectors), false).unwrap();
    let entry = write_guard::assess(&mut reader, write_guard::Resume::Never).unwrap();
    release::select(&mut reader, &record).unwrap();
    let mut fs = Fs::mount(reader.into_device(), true).unwrap();
    write_guard::begin(&mut fs, entry).unwrap();
    recovery::charge(&mut fs, &id).unwrap();
    fs.sync().unwrap();
    fs.into_device().flush().unwrap();
}
