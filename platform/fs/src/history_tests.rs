//! #396. Compare ordinary file operations with a separately committed
//! preimage under the existing ordered, acknowledged-sector cut model.
//! These names are test fixtures, not a storage namespace or ACL design.
use super::*;

const LIVE: &[u8] = b"/note";
const SAVED: &[u8] = b"/saved";

#[test]
fn interruption_cost_and_identity() {
    let old = pattern(9, 4096);
    let new = pattern(17, 4096);
    for op in ["in-place", "replacement", "rename", "delete", "recreate"] {
        for capture in [false, true] {
            let disk = fresh();
            let mut fs = Fs::mount(disk.clone(), true).unwrap();
            put(&mut fs, LIVE, &old);
            let serial = fs.stat(LIVE).unwrap().serial;
            let free = fs.free_blocks();
            let disk = disk.settle();
            let mut fs = Fs::mount(disk.clone(), true).unwrap();
            if capture {
                let before = read_all(&mut fs, LIVE).unwrap();
                fs.replace_file(SAVED, &before).unwrap();
            }
            let cost = free - fs.free_blocks();
            let boundary = disk.writes();
            match op {
                "in-place" => {
                    let h = fs.open(LIVE, rw()).unwrap();
                    assert_eq!(fs.write_at(h, 0, &new).unwrap(), new.len());
                    fs.sync().unwrap();
                    fs.close(h).unwrap();
                }
                "replacement" => fs.replace_file(LIVE, &new).unwrap(),
                "rename" => fs.rename(LIVE, b"/moved", false).unwrap(),
                "delete" => fs.unlink(LIVE).unwrap(),
                "recreate" => {
                    fs.unlink(LIVE).unwrap();
                    put(&mut fs, LIVE, &new);
                }
                _ => unreachable!(),
            }
            let mut lost = 0;
            for cut in 0..=disk.writes() {
                let mut f = Fs::mount(disk.crash(cut), true).unwrap();
                f.check().unwrap();
                let current = read_all(&mut f, LIVE);
                let moved = read_all(&mut f, b"/moved");
                let saved = read_all(&mut f, SAVED);
                if let Some(bytes) = &saved {
                    assert_eq!(bytes, &old);
                }
                if capture && cut >= boundary {
                    assert_eq!(saved.as_ref(), Some(&old));
                }
                if ![&current, &moved, &saved]
                    .into_iter()
                    .any(|x| x.as_ref() == Some(&old))
                {
                    lost += 1;
                }
                if cut == disk.writes() {
                    if op == "rename" {
                        assert_eq!(moved.as_ref(), Some(&old));
                        assert_eq!(f.stat(b"/moved").unwrap().serial, serial);
                    }
                    if matches!(op, "delete" | "rename") {
                        assert!(current.is_none());
                    } else {
                        assert_eq!(current.as_ref(), Some(&new));
                        assert_eq!(f.stat(LIVE).unwrap().serial == serial, op == "in-place");
                    }
                }
            }
            std::println!(
                "{op} capture={capture} retained_blocks={cost} capture_writes={boundary} cuts={} old_unavailable={lost}",
                disk.writes() + 1
            );
            assert_eq!(lost == 0, capture || op == "rename");
        }
    }
}

#[test]
fn forward_restore_preserves_the_intervening_edit() {
    let old = pattern(1, 4096);
    let current = pattern(2, 4096);
    every_crash_point(
        |f| {
            put(f, SAVED, &old);
            put(f, LIVE, &current);
        },
        |f| {
            let bytes = read_all(f, LIVE).unwrap();
            f.replace_file(b"/undo", &bytes).unwrap();
            let saved = read_all(f, SAVED).unwrap();
            f.replace_file(LIVE, &saved).unwrap();
        },
        |cut, total, f| {
            let visible = read_all(f, LIVE).unwrap();
            if cut == total {
                assert_eq!(visible, old);
            }
            assert_eq!(read_all(f, SAVED).unwrap(), old);
            if visible != current {
                assert_eq!(visible, old);
                assert_eq!(read_all(f, b"/undo").unwrap(), current);
            }
        },
    );
}

// The effect ledger settles only when completed > begun at admission.
// Sampling before capture would therefore publish a false success here.
#[test]
fn capture_cycle_does_not_cover_the_edit() {
    let disk = fresh();
    let mut f = Fs::mount(disk.clone(), true).unwrap();
    put(&mut f, LIVE, b"first");
    f.set_deferred_commits(true);
    let premature = f.cycles_begun();
    let bytes = read_all(&mut f, LIVE).unwrap();
    f.replace_file(SAVED, &bytes).unwrap();
    // replace_file syncs the temporary before the rename, which is
    // still deferred. The name must survive reboot before editing.
    assert!(f.pending());
    f.sync().unwrap();
    let ticket = f.cycles_begun();
    f.unlink(LIVE).unwrap();
    assert!(f.cycles_completed() > premature);
    assert_eq!(f.cycles_completed(), ticket);
    let mut before = Fs::mount(disk.settle(), true).unwrap();
    assert_eq!(read_all(&mut before, LIVE), Some(bytes.clone()));
    assert_eq!(read_all(&mut before, SAVED), Some(bytes.clone()));
    f.sync().unwrap();
    assert!(f.cycles_completed() > ticket);
    let mut after = Fs::mount(disk.settle(), true).unwrap();
    assert_eq!(after.stat(LIVE), Err(Error::NotFound));
    assert_eq!(read_all(&mut after, SAVED), Some(bytes));
}

#[test]
fn current_name_tracks_open_object_across_moves_and_replacement() {
    let mut fs = Fs::mount(fresh(), true).unwrap();
    fs.mkdir(b"/drafts").unwrap();
    put(&mut fs, b"/drafts/note", b"first");
    let h = fs.open(b"/drafts/note", rw()).unwrap();
    fs.rename(b"/drafts", b"/Documents", false).unwrap();
    assert_eq!(fs.linked_path(h).unwrap().as_deref(), Some(&b"/Documents/note"[..]));
    fs.rename(b"/Documents/note", LIVE, false).unwrap();
    assert_eq!(fs.linked_path(h).unwrap().as_deref(), Some(LIVE));
    put(&mut fs, SAVED, b"other");
    fs.rename(SAVED, LIVE, false).unwrap();
    assert_eq!(fs.linked_path(h).unwrap(), None);
    let replacement = fs.open(LIVE, rw()).unwrap();
    assert_eq!(fs.linked_path(replacement).unwrap().as_deref(), Some(LIVE));
    fs.close(h).unwrap();
    assert_eq!(fs.linked_path(h), Err(Error::BadHandle));
    fs.close(replacement).unwrap();
}
