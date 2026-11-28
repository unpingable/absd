include!("journal_support.rs");

#[test]
fn same_boot_recovered_health_can_cover_an_unattempted_projection() {
    let mut disk = Disk(Default::default());
    absd_fs::format(&mut disk, 7).unwrap();
    let mut fs = Fs::mount(disk, true).unwrap();
    fs.mkdir(b"/var").unwrap();
    fs.mkdir(b"/var/log").unwrap();
    let mut server = Server::new(fs, 6, Vec::new());
    assert!(server.attach_logger(6));
    let mut store = RpcStore::new(|frame| Ok(request(&mut server, frame)));
    store.begin().unwrap();
    let boot = *b"0123456789abcdef0123456789abcdef";
    let target;
    {
        let mut first = collector::Collector::new(&mut store, boot);
        let record = first.journal.capture(2000, "service.sshd", 6, Some(1), 0,
            b"pid=5 stream=stdout sshd: projection-cut-target\n").unwrap();
        target = record.sequence;
        // Execute the exact first half of Collector::flush_one and lose
        // this collector before its legacy append. The real Journal and
        // RPC/FSD/filesystem do the append; no projection code is mocked.
        let appended = first.journal.flush_one(&mut store, 2000).unwrap().unwrap();
        assert_eq!(appended.sequence, target);
    }
    store.begin().unwrap();
    let mut next = collector::Collector::new(&mut store, boot);
    next.poll(&mut store);
    let health = journal::read_bounded(&mut store, b"/var/log/journal-health").unwrap();
    let legacy = journal::read_bounded(&mut store, b"/var/log/sshd").unwrap();
    let retained = journal::read_bounded(&mut store, b"/var/log/journal/current").unwrap();
    assert!(String::from_utf8_lossy(&retained).contains("projection-cut-target"));
    assert!(!String::from_utf8_lossy(&legacy).contains("projection-cut-target"));
    assert!(next.journal.flushed >= target);
    assert!(String::from_utf8_lossy(&health).contains("error=None"));
    if let Some(receipt) = next.projection_completion_notice(&mut store) {
        // The shared real producer may contain other records from earlier
        // serial cases; any new receipt must exclude the recovered target.
        let start = receipt.split_whitespace().find_map(|w| w.strip_prefix("recovered_start="))
            .unwrap().parse::<u64>().unwrap();
        assert!(target <= start, "inherited target must be outside the receipt range");
    }
    next.journal.capture(2000, "service.sshd", 6, None, 0,
        b"pid=5 stream=stdout sshd: successor-own-target\n").unwrap();
    next.poll(&mut store);
    let receipt = next.projection_completion_notice(&mut store).unwrap();
    let field = |name: &str| receipt.split_whitespace()
        .find_map(|word| word.strip_prefix(name)).unwrap().parse::<u64>().unwrap();
    assert!(field("recovered_start=") >= target);
    assert!(field("attempted_through=") > field("recovered_start="));
    println!("RECOVERED PROJECTION GAP target={} {}", target, String::from_utf8_lossy(&health));
}

#[test]
fn projecting_poll_emits_without_new_kernel_credit_and_does_not_self_trigger() {
    let mut disk = Disk(Default::default());
    absd_fs::format(&mut disk, 7).unwrap();
    let mut fs = Fs::mount(disk, true).unwrap();
    fs.mkdir(b"/var").unwrap();
    fs.mkdir(b"/var/log").unwrap();
    let mut server = Server::new(fs, 6, Vec::new());
    assert!(server.attach_logger(6));
    let mut store = RpcStore::new(|frame| Ok(request(&mut server, frame)));
    store.begin().unwrap();
    let boot = *b"0123456789abcdef0123456789abcdef";
    let mut first = collector::Collector::new(&mut store, boot);
    service(1,5,b"sshd: first-completion\n");
    first.poll(&mut store);
    let notice = first.projection_completion_notice(&mut store).unwrap();
    assert!(notice.starts_with("LOGD PROJECTED boot=0123456789abcdef0123456789abcdef collector_pid="));
    assert!(notice.contains(" recovered_start=0 attempted_through="));
    assert!(first.projection_completion_notice(&mut store).is_none());
    // Logd output is itself retained by init. It must not generate an
    // unbounded chain of completion notices on otherwise idle polls.
    service(3,7,notice.as_bytes());
    first.poll(&mut store);
    assert!(first.projection_completion_notice(&mut store).is_none());
    service(1,5,b"sshd: second-completion\n");
    first.poll(&mut store);
    assert!(first.projection_completion_notice(&mut store).is_some());
}

struct UnknownSync<S> { inner: S, lose_reply: bool }
impl<S: journal::Store> journal::Store for UnknownSync<S> {
    fn mkdir(&mut self, p: &[u8]) -> Result<(), Error> { self.inner.mkdir(p) }
    fn open(&mut self, p: &[u8], f: absd_fs::OpenFlags) -> Result<u64, Error> { self.inner.open(p,f) }
    fn close(&mut self, h: u64) -> Result<(), Error> { self.inner.close(h) }
    fn fstat(&mut self, h: u64) -> Result<absd_fs::Attr, Error> { self.inner.fstat(h) }
    fn read_at(&mut self, h: u64, o: u64, b: &mut [u8]) -> Result<usize, Error> { self.inner.read_at(h,o,b) }
    fn write_at(&mut self, h: u64, o: u64, b: &[u8]) -> Result<usize, Error> { self.inner.write_at(h,o,b) }
    fn set_len(&mut self, h: u64, n: u64) -> Result<(), Error> { self.inner.set_len(h,n) }
    fn rename(&mut self, a: &[u8], b: &[u8], n: bool) -> Result<(), Error> { self.inner.rename(a,b,n) }
    fn unlink(&mut self, p: &[u8]) -> Result<(), Error> { self.inner.unlink(p) }
    fn sync(&mut self) -> Result<(), Error> {
        self.inner.sync()?;
        if self.lose_reply { Err(Error::Device(-110)) } else { Ok(()) }
    }
}
#[test]
fn unknown_sync_completion_does_not_emit_projection_receipt() {
    let mut disk = Disk(Default::default());
    absd_fs::format(&mut disk, 7).unwrap();
    let mut fs = Fs::mount(disk, true).unwrap();
    fs.mkdir(b"/var").unwrap();
    fs.mkdir(b"/var/log").unwrap();
    let mut server = Server::new(fs, 6, Vec::new());
    assert!(server.attach_logger(6));
    let mut inner = RpcStore::new(|frame| Ok(request(&mut server, frame)));
    inner.begin().unwrap();
    let mut store = UnknownSync { inner, lose_reply: false };
    let mut c = collector::Collector::new(&mut store, *b"0123456789abcdef0123456789abcdef");
    service(1,5,b"sshd: unknown-sync-target\n");
    c.poll(&mut store);
    store.lose_reply = true;
    assert!(c.projection_completion_notice(&mut store).is_none());
    store.lose_reply = false;
    NOW.fetch_add(1001, std::sync::atomic::Ordering::Relaxed);
    c.poll(&mut store);
    assert!(c.projection_completion_notice(&mut store).is_some());
}
