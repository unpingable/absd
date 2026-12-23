//! Block substrate probe: real sector transfers, the flush barrier, range and
//! rights refusals, and the append region's extent recovery, on a scratch
//! image the harness supplies zero-filled.
#![no_std]
#![no_main]

use absd_user::child_guard::wait_probe;
use absd_user::ledger::Ledger;
use absd_user::{
    BLOCK_MAX_READ_SECTORS, BLOCK_MAX_TRANSFER_SECTORS, BLOCK_SECTOR_BYTES, Block, Cell, Console,
    Error, MultiStart, Outcome, Pipe, RIGHT_KILL, RIGHT_READ, RIGHT_WRITE, SpawnHandleCopy, close,
    duplicate, program, spawn_many_copy,
};

/// Step words handed to child copies of this probe.
const CHILD_READ_ONLY: u64 = 1;
const CHILD_WRITER: u64 = 2;
const CHILD_SECTOR: u64 = 8;

/// One full multi-sector request, in sectors and bytes.
const MULTI: usize = BLOCK_MAX_TRANSFER_SECTORS as usize;
const MULTI_BYTES: usize = BLOCK_SECTOR_BYTES * MULTI;
/// Where the multi-sector section writes: one request written as a whole
/// at `MULTI_BASE`, one written sector by sector right after it. The
/// host-side image check (`scripts/block-probe-image-check.py`) expects
/// exactly these bytes there after QEMU has exited.
const MULTI_BASE: u64 = 64;
/// Where a three-sector (partial) request is written; the sector after it
/// must stay zero, in the guest and on the host image.
const PARTIAL_BASE: u64 = 96;
const PARTIAL: usize = 3;

/// The reads that bracket the long-read section in a device command trace.
const LONG_BRACKET_SECTORS: usize = 5;
const LONG_BRACKET_BEFORE: u64 = 11;
const LONG_BRACKET_AFTER: u64 = 13;
/// First of the single-sector addresses the section's ticks read, one each.
const LONG_TICK_BASE: u64 = 20;
/// The long reads' three fixed patterned regions, `LONG` sectors each; the
/// fourth is the device's last `LONG` sectors
/// (`scripts/block-probe-image-check.py` expects them on the image).
const LONG_REGION: u64 = 1024;
const LONG_OTHER: u64 = 1152;
const LONG_THIRD: u64 = 1312;
/// The longest read a backend may take, and a buffer two sectors longer:
/// one for the request past the longest read, one sentinel beyond that
/// (static: 64 KiB is not put on the two-page initial stack).
const LONG: usize = BLOCK_MAX_READ_SECTORS as usize;
const LONG_BYTES: usize = BLOCK_SECTOR_BYTES * LONG;
/// What the long-read buffer holds before every call: 0xc6. Before the
/// long reads the device holds only zeros, odd bytes (`pattern`,
/// `long_pattern` and the ledger's first payload set the low bit) and the
/// ledger's ASCII text, so no byte the kernel could have moved or left
/// staged equals the sentinel, and no expected byte does either. A byte
/// that survives a call was not written; a byte that changed was.
const LONG_SENTINEL: u8 = 0xc6;
static mut LONG_BUFFER: [u8; LONG_BYTES + 2 * BLOCK_SECTOR_BYTES] =
    [0; LONG_BYTES + 2 * BLOCK_SECTOR_BYTES];

absd_user::multi_entry!(main);

/// Writes the patterned regions the long reads use, eight sectors at a
/// time: the three fixed ones and the device's last `LONG` sectors (over
/// the tail pattern the earlier steps left, which they are done with).
/// Every byte is odd (`long_pattern`), and no run of eight bytes occurs
/// at two places in the four regions.
fn long_fixture(block: Block, sectors: u64) -> Result<(), &'static str> {
    let mut page = [0u8; MULTI_BYTES];
    for base in [LONG_REGION, LONG_OTHER, LONG_THIRD, sectors - LONG as u64] {
        for run in 0..LONG / MULTI {
            let lba = base + (run * MULTI) as u64;
            for (index, byte) in page.iter_mut().enumerate() {
                *byte = long_pattern(
                    lba + (index / BLOCK_SECTOR_BYTES) as u64,
                    index % BLOCK_SECTOR_BYTES,
                );
            }
            block
                .write_sectors(lba, &page)
                .map_err(|_| "write long read fixture")?;
        }
    }
    Ok(())
}

/// True when `span`, read from `lba`, holds exactly the fixture's bytes.
fn long_fixture_holds(lba: u64, span: &[u8]) -> bool {
    span.iter().enumerate().all(|(index, byte)| {
        *byte
            == long_pattern(
                lba + (index / BLOCK_SECTOR_BYTES) as u64,
                index % BLOCK_SECTOR_BYTES,
            )
    })
}

/// The long-read fixture's byte at `index` of sector `lba`: a mix of the
/// byte's absolute position on the device (the SplitMix64 finalizer, a
/// public-domain bit mixer, written out here), low bit set. Unlike `pattern`
/// it has no period (that one repeats every 256 sectors and every 256
/// bytes), so bytes taken from any other place in the four regions,
/// whatever the displacement, do not compare equal over a run: no eight
/// bytes of the fixture occur twice in it
/// (`scripts/block-probe-image-check.py` checks that on the host).
fn long_pattern(lba: u64, index: usize) -> u8 {
    let mut mixed = lba * BLOCK_SECTOR_BYTES as u64 + index as u64;
    mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    (mixed ^ (mixed >> 31)) as u8 | 1
}

/// Reads longer than a page. A backend either takes them all, and then
/// every byte is the fixture's, or refuses them all with `Invalid` and
/// leaves the destination untouched. One past the longest read is refused
/// everywhere. Which outcome a backend must give is not this program's to
/// know: the kernel reports it on the serial log and the harness holds it
/// to the backend (Makefile `block-probe-test`).
///
/// Each span (9, 23 and 128 sectors of `LONG_REGION`) is read right after
/// a full-length read of another region, and those alternate between
/// `LONG_OTHER` and `LONG_THIRD`. So for every long read here, each sector
/// slot it fills held different bytes just before it, whatever the kernel
/// moved last: a sector that is not this transfer's cannot compare equal.
/// The last read is the exact fit at the device's end, the fourth
/// patterned region, right after a full read of `LONG_REGION`.
///
/// Every call whose device commands matter is separated from the next by
/// a `tick`: a single-sector read of an address used once, so a device
/// command trace attributes each command to one call.
fn long_reads(block: Block, sectors: u64) -> Result<(), &'static str> {
    let mut ticks = 0u64;
    let mut tick = || {
        let mut sector = [0u8; BLOCK_SECTOR_BYTES];
        ticks += 1;
        block
            .read_sector(LONG_TICK_BASE + ticks - 1, &mut sector)
            .map_err(|_| "tick read")
    };
    let long = unsafe { &mut *core::ptr::addr_of_mut!(LONG_BUFFER) };
    long.fill(LONG_SENTINEL);
    tick()?;
    if block.read_sectors(0, &mut long[..LONG_BYTES + BLOCK_SECTOR_BYTES]) != Err(Error::Invalid)
        || long.iter().any(|byte| *byte != LONG_SENTINEL)
    {
        return Err("read past the longest read");
    }
    tick()?;
    let mut taken = None;
    // One read of `bytes` into the start of `buffer`, held to the outcome
    // the first one gave. The whole buffer is a sentinel first: a taken
    // read must leave everything past its span untouched (nothing but the
    // requested bytes is published), a refused one the whole buffer.
    let mut read = |lba: u64, buffer: &mut [u8], bytes: usize| -> Result<bool, &'static str> {
        buffer.fill(LONG_SENTINEL);
        let (span, beyond) = buffer.split_at_mut(bytes);
        match block.read_sectors(lba, span) {
            Ok(()) if taken != Some(false) => {
                taken = Some(true);
                if !long_fixture_holds(lba, span) {
                    return Err("long read content");
                }
                if beyond.iter().any(|byte| *byte != LONG_SENTINEL) {
                    return Err("long read wrote past its span");
                }
                Ok(true)
            }
            Err(Error::Invalid) if taken != Some(true) => {
                taken = Some(false);
                if span
                    .iter()
                    .chain(beyond.iter())
                    .any(|byte| *byte != LONG_SENTINEL)
                {
                    return Err("refused long read wrote its destination");
                }
                Ok(false)
            }
            _ => Err("long read"),
        }
    };
    for (count, offset, other) in [
        (MULTI + 1, 3u64, LONG_OTHER),
        (3 * MULTI - 1, 40, LONG_THIRD),
        (LONG, 0, LONG_OTHER),
    ] {
        read(other, long, LONG_BYTES)?;
        tick()?;
        read(LONG_REGION + offset, long, count * BLOCK_SECTOR_BYTES)?;
        tick()?;
    }
    // One more separating read, of a patterned sector this section reads
    // nowhere else.
    let mut marked = [0u8; BLOCK_SECTOR_BYTES];
    block
        .read_sector(PARTIAL_BASE, &mut marked)
        .map_err(|_| "patterned tick read")?;
    if marked.iter().all(|byte| *byte == 0) {
        return Err("patterned tick sector");
    }
    // The exact fit at the device's end: taken where long reads are, and
    // then every byte is the fixture's (no zeros: a sector of zeros could
    // come from anywhere).
    let end = sectors - LONG as u64;
    {
        long.fill(LONG_SENTINEL);
        let (span, beyond) = long.split_at_mut(LONG_BYTES);
        match block.read_sectors(end, span) {
            Ok(()) if taken == Some(true) => {
                if beyond.iter().any(|byte| *byte != LONG_SENTINEL) {
                    return Err("long read exact fit wrote past its span");
                }
                if !long_fixture_holds(end, span) {
                    return Err("long read exact fit content");
                }
            }
            Err(Error::Invalid)
                if taken == Some(false)
                    && span
                        .iter()
                        .chain(beyond.iter())
                        .all(|byte| *byte == LONG_SENTINEL) => {}
            _ => return Err("long read exact fit at end"),
        }
    }
    tick()?;
    // A long read that would straddle the device's end is refused whole.
    if taken == Some(true) {
        long.fill(LONG_SENTINEL);
        if block.read_sectors(sectors - LONG as u64 + 1, &mut long[..LONG_BYTES])
            != Err(Error::Invalid)
            || long.iter().any(|byte| *byte != LONG_SENTINEL)
        {
            return Err("long read range");
        }
    }
    tick()?;
    Ok(())
}

fn pattern(lba: u64, index: usize) -> u8 {
    (lba as u8)
        .wrapping_mul(31)
        .wrapping_add((index as u8).wrapping_mul(7))
        | 1
}

/// The byte the multi-sector section expects at `index` of a buffer that
/// starts at sector `base`: the single-sector pattern with the top bit set,
/// so the two sections can never be confused.
fn multi_pattern(base: u64, index: usize) -> u8 {
    pattern(
        base + (index / BLOCK_SECTOR_BYTES) as u64,
        index % BLOCK_SECTOR_BYTES,
    ) | 0x80
}

fn run(console: Console, block: Block, step: u64) -> Result<(), &'static str> {
    let info = block.info().map_err(|_| "info")?;
    if info.sector_bytes != BLOCK_SECTOR_BYTES as u64 || info.sectors < 16 {
        return Err("geometry");
    }
    console
        .line(format_args!(
            "BLOCK PROBE step={step} sectors={}\n",
            info.sectors
        ))
        .map_err(|_| "write")?;

    // The append region on the still-zero image: cross a sector boundary,
    // then recover the exact length and content through a fresh scan.
    let mut ledger = Ledger::open(block).map_err(|_| "ledger open")?;
    if !ledger.is_empty() {
        return Err("ledger not empty");
    }
    let mut first = [0u8; 700];
    for (index, byte) in first.iter_mut().enumerate() {
        *byte = (index as u8).wrapping_mul(13) | 1;
    }
    ledger.append(&first).map_err(|_| "ledger append")?;
    ledger.flush().map_err(|_| "ledger flush")?;
    let second = b"second append after the barrier";
    ledger.append(second).map_err(|_| "ledger append 2")?;
    let expected_length = (first.len() + second.len()) as u64;
    if ledger.len() != expected_length {
        return Err("ledger length");
    }
    let reopened = Ledger::open(block).map_err(|_| "ledger reopen")?;
    if reopened.len() != expected_length {
        return Err("ledger recovered length");
    }
    let mut read = [0u8; 731];
    if reopened.read_at(0, &mut read).map_err(|_| "ledger read")? != read.len()
        || read[..700] != first
        || &read[700..] != second
    {
        return Err("ledger content");
    }
    if reopened
        .read_at(expected_length, &mut read)
        .map_err(|_| "ledger tail read")?
        != 0
    {
        return Err("ledger past end");
    }
    console
        .line(format_args!("LEDGER EXTENT OK bytes={expected_length}\n"))
        .map_err(|_| "write")?;

    // Raw sector transfers at the far end of the device.
    let base = info.sectors - 4;
    let mut sector = [0u8; BLOCK_SECTOR_BYTES];
    for lba in base..info.sectors {
        for (index, byte) in sector.iter_mut().enumerate() {
            *byte = pattern(lba, index);
        }
        block
            .write_sector(lba, &sector)
            .map_err(|_| "write sector")?;
    }
    for lba in base..info.sectors {
        block
            .read_sector(lba, &mut sector)
            .map_err(|_| "read sector")?;
        if sector
            .iter()
            .enumerate()
            .any(|(index, byte)| *byte != pattern(lba, index))
        {
            return Err("sector content");
        }
    }
    console
        .line(format_args!("BLOCK READ WRITE OK\n"))
        .map_err(|_| "write")?;
    block.flush().map_err(|_| "flush")?;
    console
        .line(format_args!("BLOCK FLUSH OK\n"))
        .map_err(|_| "write")?;

    // One request, several sectors. A full request is written whole and
    // read back whole, then cross-checked sector by sector through the
    // single-sector path; the next span is written sector by sector and
    // read back in one request. Both paths must agree on every byte, and
    // partial requests (one and three sectors) must see the same bytes.
    let mut page = [0u8; MULTI_BYTES];
    for (index, byte) in page.iter_mut().enumerate() {
        *byte = multi_pattern(MULTI_BASE, index);
    }
    block
        .write_sectors(MULTI_BASE, &page)
        .map_err(|_| "write sectors")?;
    let mut back = [0u8; MULTI_BYTES];
    block
        .read_sectors(MULTI_BASE, &mut back)
        .map_err(|_| "read sectors")?;
    if back != page {
        return Err("sectors content");
    }
    for index in 0..MULTI {
        block
            .read_sector(MULTI_BASE + index as u64, &mut sector)
            .map_err(|_| "read sector after multi write")?;
        if sector != page[index * BLOCK_SECTOR_BYTES..(index + 1) * BLOCK_SECTOR_BYTES] {
            return Err("sectors cross-check");
        }
    }
    let second_base = MULTI_BASE + MULTI as u64;
    for index in 0..MULTI {
        for (offset, byte) in sector.iter_mut().enumerate() {
            *byte = multi_pattern(second_base, index * BLOCK_SECTOR_BYTES + offset);
        }
        block
            .write_sector(second_base + index as u64, &sector)
            .map_err(|_| "write sector before multi read")?;
    }
    block
        .read_sectors(second_base, &mut back)
        .map_err(|_| "read sectors after single writes")?;
    if back
        .iter()
        .enumerate()
        .any(|(index, byte)| *byte != multi_pattern(second_base, index))
    {
        return Err("sectors after single writes");
    }
    back.fill(0);
    block
        .read_sectors(MULTI_BASE + 2, &mut back[..3 * BLOCK_SECTOR_BYTES])
        .map_err(|_| "read three sectors")?;
    if back[..3 * BLOCK_SECTOR_BYTES] != page[2 * BLOCK_SECTOR_BYTES..5 * BLOCK_SECTOR_BYTES] {
        return Err("three sectors content");
    }
    block
        .read_sectors(
            MULTI_BASE + MULTI as u64 - 1,
            &mut back[..BLOCK_SECTOR_BYTES],
        )
        .map_err(|_| "read one sector")?;
    if back[..BLOCK_SECTOR_BYTES] != page[(MULTI - 1) * BLOCK_SECTOR_BYTES..] {
        return Err("one sector content");
    }
    // A partial request as a write: three sectors land, the fourth stays
    // zero (a count one too high would put stale staging bytes there).
    let mut partial = [0u8; PARTIAL * BLOCK_SECTOR_BYTES];
    for (index, byte) in partial.iter_mut().enumerate() {
        *byte = multi_pattern(PARTIAL_BASE, index);
    }
    block
        .write_sectors(PARTIAL_BASE, &partial)
        .map_err(|_| "write three sectors")?;
    block
        .read_sectors(
            PARTIAL_BASE,
            &mut back[..(PARTIAL + 1) * BLOCK_SECTOR_BYTES],
        )
        .map_err(|_| "read after partial write")?;
    if back[..PARTIAL * BLOCK_SECTOR_BYTES] != partial
        || back[PARTIAL * BLOCK_SECTOR_BYTES..(PARTIAL + 1) * BLOCK_SECTOR_BYTES]
            .iter()
            .any(|byte| *byte != 0)
    {
        return Err("partial write extent");
    }
    console
        .line(format_args!("BLOCK MULTI SECTOR OK sectors={MULTI}\n"))
        .map_err(|_| "write")?;

    // Multi-sector refusals: an empty request, one past the bound, a span
    // that would straddle the device's end, an unrepresentable span, a
    // buffer that is not whole sectors, and a read-only copy. The refused
    // straddling write must leave the tail sectors exactly as written.
    let oversize = [0u8; MULTI_BYTES + BLOCK_SECTOR_BYTES];
    if block.read_sectors(MULTI_BASE, &mut back[..0]) != Err(Error::Invalid)
        || block.write_sectors(MULTI_BASE, &oversize) != Err(Error::Invalid)
        || block.write_sectors(info.sectors - 4, &page) != Err(Error::Invalid)
        || block.read_sectors(info.sectors - 4, &mut back) != Err(Error::Invalid)
        || block.read_sectors(u64::MAX - 2, &mut back) != Err(Error::Invalid)
        || block.read_sectors(MULTI_BASE, &mut back[..BLOCK_SECTOR_BYTES + 1])
            != Err(Error::Invalid)
        || block.read_sectors(info.sectors - MULTI as u64 + 1, &mut back) != Err(Error::Invalid)
    {
        return Err("multi range");
    }
    // The exact fit at the device's end is accepted and sees the tail
    // pattern after four still-zero sectors.
    block
        .read_sectors(info.sectors - MULTI as u64, &mut back)
        .map_err(|_| "read exact fit at end")?;
    if back.iter().enumerate().any(|(index, byte)| {
        let lba = info.sectors - MULTI as u64 + (index / BLOCK_SECTOR_BYTES) as u64;
        let expected = if lba < base {
            0
        } else {
            pattern(lba, index % BLOCK_SECTOR_BYTES)
        };
        *byte != expected
    }) {
        return Err("exact fit content");
    }
    for lba in base..info.sectors {
        block
            .read_sector(lba, &mut sector)
            .map_err(|_| "read tail after refused span")?;
        if sector
            .iter()
            .enumerate()
            .any(|(index, byte)| *byte != pattern(lba, index))
        {
            return Err("refused span touched the device");
        }
    }
    let reader = Block::from_raw(duplicate(block.raw(), RIGHT_READ).map_err(|_| "narrow multi")?);
    if reader.write_sectors(MULTI_BASE, &page) != Err(Error::Rights)
        || reader.read_sectors(MULTI_BASE, &mut back).is_err()
        || back != page
    {
        return Err("multi rights");
    }
    close(reader.raw()).map_err(|_| "close narrow multi")?;
    console
        .line(format_args!("BLOCK MULTI REFUSALS OK\n"))
        .map_err(|_| "write")?;
    // One line for both outcomes: this output is compared byte for byte on
    // every backend. Which outcome a backend gave is the kernel's to report
    // on the serial log (`ATA DMA first-complete read sectors=128`, or
    // `BLOCK LONG READ REFUSED backend=...`).
    // Two reads no other step makes (five sectors at these addresses)
    // bracket the section, so a device command trace can be cut to it
    // (scripts/block-probe-commands.py).
    // A device too short for the fixture does not exercise long reads.
    if info.sectors >= LONG_THIRD + 2 * LONG as u64 + 4 {
        long_fixture(block, info.sectors)?;
        let mut bracket = [0u8; LONG_BRACKET_SECTORS * BLOCK_SECTOR_BYTES];
        block
            .read_sectors(LONG_BRACKET_BEFORE, &mut bracket)
            .map_err(|_| "read before long reads")?;
        long_reads(block, info.sectors)?;
        block
            .read_sectors(LONG_BRACKET_AFTER, &mut bracket)
            .map_err(|_| "read after long reads")?;
    }
    console
        .line(format_args!("BLOCK LONG READ OK\n"))
        .map_err(|_| "write")?;

    // Negative controls: the device's edge, rights, and impossible rights.
    if block.read_sector(info.sectors, &mut sector) != Err(Error::Invalid)
        || block.write_sector(u64::MAX, &sector) != Err(Error::Invalid)
    {
        return Err("range");
    }
    let reader = Block::from_raw(duplicate(block.raw(), RIGHT_READ).map_err(|_| "narrow")?);
    if reader.write_sector(base, &sector) != Err(Error::Rights)
        || reader.flush() != Err(Error::Rights)
        || reader.read_sector(base, &mut sector).is_err()
    {
        return Err("rights");
    }
    close(reader.raw()).map_err(|_| "close narrow")?;
    if duplicate(block.raw(), RIGHT_KILL) != Err(Error::Rights) {
        return Err("kill right");
    }
    console
        .line(format_args!("BLOCK REFUSALS OK\n"))
        .map_err(|_| "write")?;

    // Two processes and one device. The kernel enforces rights on each
    // copied handle, nothing more: a read-only copy cannot write, a
    // write-capable copy can. Which processes hold a write-capable copy is
    // init's exclusive-writer policy (one durable worker at a time), not a kernel
    // guarantee, and this records that boundary exactly.
    if spawn_child(console, block, RIGHT_READ, CHILD_READ_ONLY)? != Outcome::Exited(0) {
        return Err("read-only child");
    }
    for (index, byte) in sector.iter_mut().enumerate() {
        *byte = pattern(CHILD_SECTOR, index);
    }
    block
        .write_sector(CHILD_SECTOR, &sector)
        .map_err(|_| "seed child sector")?;
    if spawn_child(console, block, RIGHT_READ | RIGHT_WRITE, CHILD_WRITER)? != Outcome::Exited(0) {
        return Err("writer child");
    }
    block
        .read_sector(CHILD_SECTOR, &mut sector)
        .map_err(|_| "read child sector")?;
    if sector.iter().any(|byte| *byte != 0x5a) {
        return Err("writer child sector");
    }
    console
        .line(format_args!(
            "BLOCK SINGLE WRITER policy=init kernel_enforced=rights-only\n"
        ))
        .map_err(|_| "write")?;
    console
        .line(format_args!("BLOCK WRITER RIGHTS OK\n"))
        .map_err(|_| "write")?;
    Ok(())
}

/// Runs a copy of this probe with a copied device handle and a step cell.
fn spawn_child(
    console: Console,
    block: Block,
    rights: u64,
    step: u64,
) -> Result<Outcome, &'static str> {
    let input = Pipe::create().map_err(|_| "child input pipe")?;
    let cell = Cell::create(step).map_err(|_| "child step cell")?;
    let copies = [
        SpawnHandleCopy::new(input.raw(), RIGHT_READ),
        SpawnHandleCopy::new(block.raw(), rights),
        SpawnHandleCopy::new(cell.raw(), RIGHT_READ),
        SpawnHandleCopy::console(console.raw(), RIGHT_WRITE),
    ];
    let child = spawn_many_copy(program::BLOCK_PROBE, &copies).map_err(|_| "child spawn")?;
    close(input.raw()).map_err(|_| "child input close")?;
    let outcome = wait_probe(child, 5_000).map_err(|_| "child wait or cleanup")?;
    close(cell.raw()).map_err(|_| "child cell close")?;
    Ok(outcome)
}

/// A child copy: prove what its copied handle can and cannot do.
fn run_child(block: Block, step: u64) -> i32 {
    let mut sector = [0x5au8; BLOCK_SECTOR_BYTES];
    match step {
        CHILD_READ_ONLY => {
            let refused = block.write_sector(CHILD_SECTOR, &sector) == Err(Error::Rights)
                && block.flush() == Err(Error::Rights)
                && block.read_sector(CHILD_SECTOR, &mut sector).is_ok();
            if refused { 0 } else { 3 }
        }
        CHILD_WRITER => {
            if block.write_sector(CHILD_SECTOR, &sector).is_ok() && block.flush().is_ok() {
                0
            } else {
                4
            }
        }
        _ => 5,
    }
}

fn main(start: MultiStart) -> i32 {
    let console = start.console;
    if start.handles.len() != 4 {
        return 90;
    }
    let block = Block::from_raw(start.handles[1]);
    let step = match Cell::from_raw(start.handles[2]).read() {
        Ok((_, value)) => value,
        Err(_) => return 91,
    };
    if step == CHILD_READ_ONLY || step == CHILD_WRITER {
        return run_child(block, step);
    }
    match run(console, block, step) {
        Ok(()) => 0,
        Err(step) => {
            let _ = console.line(format_args!("block-probe: FAILED at {step}\n"));
            92
        }
    }
}
