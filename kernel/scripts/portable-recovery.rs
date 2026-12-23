// Host fixture for test-portable-recovery.py. The two devices model
// different layers. No device reset, controller timing or guest is simulated.
extern crate alloc;
use absd_fs::{Device, Error, Fs, OpenFlags, SECTOR};
use absd_fsd::{
    recovery::{self, Boot, Previous, Refusal},
    resume,
    write_guard::*,
};
use absd_kernel::{
    gpt, native_installer, program, root_binding::*, storage_fence::Fence, survey_facts,
};

mod install {
    // INSTALL_DISK
    use super::*;
    use survey_facts::PortableLoader;

    pub fn roundtrip(payload: &[u8], loader: PortableLoader, nvme: bool) {
        let mut target = device();
        target.route[3] = u8::from(nvme);
        target.route[4] = 7;
        let mut disk = MemoryDisk::default();
        let token = installer::token(&mut disk, payload, &target).unwrap();
        assert_eq!(
            installer::install_with_setup(
                &mut disk,
                payload,
                target,
                Consent::Overwrite(token),
                &installer::Setup::default(),
                Some(loader),
                draw
            ),
            Outcome::Installed
        );
        assert_eq!(disk.write_order.last(), Some(&0));
        let offset = u64::from_le_bytes(payload[8..16].try_into().unwrap());
        let mut record = [0; 4096];
        disk.read(offset / 4096 * 8, &mut record).unwrap();
        let prefix = b"multiboot2 /BOOT/KERNEL.ELF ";
        let start = record
            .windows(prefix.len())
            .position(|s| s == prefix)
            .unwrap()
            + prefix.len();
        let line = record[start..].split(|b| *b == b'\n').next().unwrap();
        // Full Multiboot2 information and command-line tag, including NUL and end.
        let size = 9 + line.len();
        let total = 16 + size.next_multiple_of(8);
        let mut info = vec![0; total];
        for (at, n) in [(0, total), (8, 1), (12, size), (total - 4, 8)] {
            info[at..at + 4].copy_from_slice(&(n as u32).to_le_bytes());
        }
        info[16..16 + line.len()].copy_from_slice(line);
        let words = absd_kernel::boot_line::find(&info).bytes().unwrap();
        assert_eq!(words, line);
        let Some(installer::StorageProfile::Installed(root)) =
            installer::parse_profile(words.split(|b| *b == b' '))
        else {
            panic!("profile")
        };
        let mut live = device();
        live.route = [5, 4, 1, u8::from(nvme), 7, 0, 0, 0];
        let mut locate =
            || gpt::locate(live.sectors, &root.guid, |lba, buf| disk.read(lba, buf)).unwrap();
        let inspected = Inspected {
            request: Request {
                root,
                cycles_per_ms: Some(1),
            },
            partition: locate(),
        };
        let second = locate();
        let local = if nvme {
            Fence::LocalNvme
        } else {
            Fence::LocalAhci
        };
        let publish = |d: &Device<'_>, part, f| inspected.publication(d, part, f);
        let (fence, reason) = publish(&live, second, local).unwrap();
        assert_eq!((fence.word(), reason), (3, None));
        guard::dirty(fence.word(), true);
        for changed in [
            gpt::Partition {
                disk_guid: gpt::Guid::ZERO,
                ..second
            },
            gpt::Partition {
                guid: gpt::Guid::ZERO,
                ..second
            },
            gpt::Partition {
                first_lba: second.first_lba + 1,
                ..second
            },
            gpt::Partition {
                sectors: second.sectors - 1,
                ..second
            },
        ] {
            assert!(publish(&live, changed, local).is_none());
        }
        // A checked reset of a different controller cannot bless a clone.
        live.serial = b"replacement";
        let (generic, why) = publish(&live, second, local).unwrap();
        assert_eq!((generic.word(), why), (0, Some("binding-mismatch")));
        guard::dirty(generic.word(), false);
        guard::clean(generic.word());
        live.serial = b"";
        assert_eq!(
            publish(&live, second, local).unwrap().1,
            Some("serial-absent")
        );
        println!(
            "{loader:?} nvme={nvme} local=3 clone=0 reason={} dirty writes=0 flushes=0 prompts=0",
            why.unwrap()
        );
    }
}

mod guard {
    // GUARD_DISK
    static mut LOCAL_FENCE: bool = false;
    mod local_console {
        pub fn enabled() -> bool {
            true
        }
        #[allow(dead_code)]
        pub enum Recovery { Resume, Shutdown }
        pub fn confirm_recovery(count: &core::cell::Cell<usize>) -> Result<Recovery, &'static str> {
            count.set(count.get() + 1);
            Ok(Recovery::Resume)
        }
        pub fn hold(_: &core::cell::Cell<usize>, _: &str, _: Option<()>) -> ! {
            panic!("hold")
        }
    }
    fn run_private_fsd(
        _: &core::cell::Cell<usize>,
        disk: Disk,
        _: bool,
        _: bool,
    ) -> Result<i32, ()> {
        let mut fs = Fs::mount(disk, false).unwrap();
        Ok(if check_local(&mut fs).unwrap().needs_confirmation() {
            42
        } else {
            0
        })
    }
    fn prompt(console: &core::cell::Cell<usize>, block: Disk, arg: u64) -> Result<bool, String> {
        let mode = program::init_mode(arg);
        unsafe {
            LOCAL_FENCE = INIT_LOCAL;
        }
        let mut local = None;
        (|| -> Result<(), String> {
            let resume_local = INIT_DECISION;
            local = Some(resume_local);
            Ok(())
        })()?;
        local.ok_or_else(|| "unexpected shutdown".into())
    }
    pub fn clean(word: u64) {
        let disk = stopped_boot(false);
        let mut fs = Fs::mount(disk.clone(), true).unwrap();
        finish(&mut fs, &boot(), false).unwrap();
        drop(fs);
        let count = core::cell::Cell::new(0);
        let arg =
            program::init_with_fence(program::init_arg(program::INIT_MODE_SERVED_FSD, 0), word);
        assert!(!prompt(&count, disk.clone(), arg).unwrap());
        assert_eq!(count.get(), 0);
        let mut reader = Fs::mount(disk.clone(), false).unwrap();
        let admission = assess(&mut reader, Resume::Allowed).unwrap();
        drop(reader);
        let mut writer = Fs::mount(disk.clone(), true).unwrap();
        let before = counters(&disk);
        begin(&mut writer, admission).unwrap();
        assert_eq!(counters(&disk), (before.0 + 1, before.1 + 1));
    }
    pub fn dirty(word: u64, expect: bool) {
        let disk = image(Some(&State::Fresh.bytes()));
        let mut fs = Fs::mount(disk.clone(), true).unwrap();
        put(&mut fs, resume::PATH, &resume::none());
        let entry = assess(&mut fs, Resume::Never).unwrap();
        begin(&mut fs, entry).unwrap();
        recovery::charge(&mut fs, &boot()).unwrap();
        fs.sync().unwrap();
        drop(fs);
        let before = counters(&disk);
        let count = core::cell::Cell::new(0);
        let arg =
            program::init_with_fence(program::init_arg(program::INIT_MODE_SERVED_FSD, 0), word);
        let local = prompt(&count, disk.clone(), arg).unwrap();
        assert_eq!((count.get(), local), (usize::from(expect), expect));
        let mut ro = Fs::mount(disk.clone(), false).unwrap();
        let result = assess(
            &mut ro,
            if local {
                Resume::Local
            } else {
                Resume::Allowed
            },
        );
        if expect {
            assert!(result.unwrap().needs_confirmation());
        } else {
            assert_eq!(result, Err(Refusal::Unfenced(Previous::NotReady)));
        }
        assert_eq!(before, counters(&disk));
    }
}

fn main() {
    use survey_facts::PortableLoader::{Bios, Efi64};
    let payload = std::fs::read(std::env::args().nth(1).unwrap()).unwrap();
    for loader in [Bios, Efi64] {
        for nvme in [true, false] {
            install::roundtrip(&payload, loader, nvme);
        }
    }
}
