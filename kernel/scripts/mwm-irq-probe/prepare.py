"""Layer the terminal probe and the matched display IRQ diagnostic onto a source export."""
import pathlib
import subprocess
import sys

here = pathlib.Path(__file__).resolve().parent
tree = pathlib.Path(sys.argv[1]).resolve()
variant = sys.argv[2]
terminal = pathlib.Path(sys.argv[3]).resolve()
assert variant == "after"


def edit(path, old, new):
    path = tree / path
    content = path.read_text()
    if content.count(old) != 1:
        raise SystemExit(f"{path}: expected exactly one match for {old!r}")
    path.write_text(content.replace(old, new, 1))


subprocess.run(
    ["git", "apply", "-p0", "--exclude=src/syscalls/display.rs", str(terminal)],
    cwd=tree, check=True,
)
(tree / "src/display_irq_probe.rs").write_bytes((here / "probe.rs").read_bytes())
edit("src/main.rs", "mod framebuffer;", "mod framebuffer;\n#[cfg(feature = \"mwm-experiment\")]\nmod display_irq_probe;")
path = "src/syscalls/display.rs"
edit(path, """    if !mutates(number) {""", """    let Some(slot) = number.checked_sub(0x7fd0).filter(|slot| *slot < 5) else {
        return unsafe { call_inner(current, number, a, b, c) };
    };
    let start = crate::display_irq_probe::begin(slot as usize);
    let result = unsafe { call_inner(current, number, a, b, c) };
    crate::display_irq_probe::end(slot as usize, start);
    result
}

unsafe fn call_inner(current: usize, number: u64, a: u64, b: u64, c: u64) -> i64 {
    if !mutates(number) {""")
words = ("crate::framebuffer::clear_words()" if variant == "before"
         else "crate::framebuffer::clear_display(absd_fbcon::Stores::Words)")
for indent in (20, 16):
    edit(path, f"\n{' ' * indent}{words};",
         f"\n{' ' * indent}crate::display_irq_probe::clear(|| {words});")

path = "src/syscalls.rs"
edit(path, """        let number = crate::arch_runtime::syscall_number(frame);
        crate::smp_measure::syscall(number);""", """        let number = crate::arch_runtime::syscall_number(frame);
        #[cfg(feature = "mwm-experiment")]
        if number == 0x7fd0 {
            crate::display_irq_probe::open_trap(frame);
        }
        crate::smp_measure::syscall(number);""")
old = "crate::framebuffer::clear()" if variant == "before" else (
    "crate::framebuffer::clear_display(absd_fbcon::Stores::Pixels)"
)
edit(path, f"                {old};", f"                crate::display_irq_probe::clear(|| {old});")
edit(path, """        Ok(closed) => {
            let table = unsafe { table() };""", """        Ok(closed) => {
            #[cfg(feature = "mwm-experiment")]
            let timed_close = (matches!(closed.object, Object::Display(_))
                && closed.rights & RIGHT_WRITE != 0 && unsafe { display::state() }.writers == 1)
                .then(crate::display_irq_probe::begin_close);
            let table = unsafe { table() };""")
edit(path, """            unsafe { retire_fsd_accounts() };
            0""", """            unsafe { retire_fsd_accounts() };
            #[cfg(feature = "mwm-experiment")]
            if let Some(start) = timed_close {
                crate::display_irq_probe::end_close(start);
            }
            0""")

if variant == "after":
    edit("src/framebuffer.rs", """    unsafe { core::arch::asm!("sti", "nop", "cli", options(nostack, preserves_flags)) };""",
         """    let before = crate::display_irq_probe::tsc();
    unsafe { core::arch::asm!("sti", "nop", "cli", options(nostack, preserves_flags)) };
    let after = crate::display_irq_probe::tsc();
    crate::display_irq_probe::pulse(before, after);""")

path = "user/src/mwm_session_guest.rs"
edit(path, "    let handle = unsafe { syscall3(0x7fd0, 0, 0, 0) };",
     """    let (handle, started, ended): (i64, u64, u64);
    // Keep the two fenced TSC reads and the production INT in one asm block.
    // The INT frame preserves r8 and restores the caller's IF on IRET.
    unsafe {
        core::arch::asm!(
            "lfence", "rdtsc", "lfence",
            "shl rdx, 32", "or rax, rdx", "mov r8, rax",
            "xor edx, edx", "xor edi, edi", "xor esi, esi", "mov eax, 0x7fd0",
            "int 0x80", "mov r9, rax",
            "lfence", "rdtsc", "lfence", "shl rdx, 32", "or rax, rdx",
            lateout("r8") started, lateout("r9") handle, lateout("rax") ended,
            lateout("rdx") _, lateout("rdi") _, lateout("rsi") _, options(nostack),
        );
    }
    let cycles = ended - started;""")
edit(path, "    let handle = handle as u64;",
     """    line(console, format_args!("MWM IRQ OPEN TSC {started} {ended}\\n"))?;
    line(console, format_args!("MWM IRQ CALL open {cycles}\\n"))?;
    let handle = handle as u64;""")
edit(path, "        if unsafe { syscall3(0x7fd3, self.handle, next, self.generation) } != 0 {",
     """        let started = probe_tsc();
        let result = unsafe { syscall3(0x7fd3, self.handle, next, self.generation) };
        let cycles = probe_tsc() - started;
        if result != 0 {""")
edit(path, """        self.operation = next;
        Ok(())
    }
}

fn ledger(""", """        line(self.console, format_args!("MWM IRQ CALL mask {cycles}\\n")).map_err(|_| SinkError)?;
        self.operation = next;
        Ok(())
    }
}

fn ledger(""")
edit(path, """    let closed = close(handle);
    result?;
    closed.map_err(|_| "display close")""",
     """    let started = probe_tsc();
    let closed = close(handle);
    let cycles = probe_tsc() - started;
    result?;
    closed.map_err(|_| "display close")?;
    line(console, format_args!("MWM IRQ CALL close {cycles}\\n"))?;
    // Keep this guest available for the stopped post-close observation.
    loop {
        yield_now();
    }""")

path = "user/src/bin/mwm_session_client.rs"
edit(path, """struct OperatorClient {
    input: Option<InputChannel>,""", """struct OperatorClient {
    input: Option<InputChannel>,
    probe_exit: bool,""")
edit(path, """            operator: Operator::new_const(),""", """            operator: Operator::new_const(),
            probe_exit: false,""")
edit(path, """        if let Some(record) = applied.message.physical
            && self.operator.press""", """        if applied.active && applied.known && applied.message.physical.is_some_and(|record| {
            matches!(record.event(), absd_abi::keyboard::Event::Press { usage: 29, .. })
        }) {
            self.probe_exit = true;
        }
        if let Some(record) = applied.message.physical
            && self.operator.press""")
edit(path, """            Self::Terminal(client) => Ok(client.exit),
            Self::Operator(_) => Ok(None),""", """            Self::Terminal(client) => Ok(client.exit),
            Self::Operator(client) => Ok(client.probe_exit.then_some(Exit::Quit)),""")

path = "scripts/mwm-session-run.py"
edit(path, """            for index, op in enumerate(("open", "info", "present", "mask", "restore", "clear")):""",
     """            for index, op in enumerate(TIMING_ROWS):""")
edit(path, "\ndef capture_phase(", """
TIMING_ROWS = (
    "open", "info", "present", "mask", "restore", "clear", "close",
    "open-head", "open-middle", "open-tail", "mask-head", "mask-middle", "mask-tail",
    "close-head", "close-middle", "close-tail", "open-min", "mask-min", "close-min",
    "open-body-start-tsc", "open-first-before-tsc", "open-first-after-tsc",
    "open-last-before-tsc", "open-last-after-tsc", "open-body-end-tsc",
    "open-irq-off", "mask-irq-off", "close-irq-off",
)


def capture_close(run, address, mark):
    session = run["session"]
    end = session.wait(b"MWM IRQ CALL close ", mark)
    end = session.wait(b"\\n", end)
    prefix = bytes(session.log[:end])
    turns = list(DISPLAY_END.finditer(prefix))
    if not turns:
        raise OracleError("missing final display settlement")
    turn, calls = map(int, turns[-1].groups())
    progress_at = progress_address(prefix)
    rows = [f"closed {turn} {calls}\\n"]

    def stopped():
        monitor = run["monitor"]
        begun, done = parse_progress(monitor.command(f"xp /2gx {progress_at:#x}"), progress_at)
        if begun != done or done != calls + 1:
            raise OracleError(f"post-close progress {begun}/{done}; expected {calls + 1}")
        for index, op in enumerate(TIMING_ROWS):
            at = address + 16 * index
            count, cycles = parse_progress(monitor.command(f"xp /2gx {at:#x}"), at)
            rows.append(f"{op} {count} {cycles}\\n")

    image = capture(run["monitor"], run["output"] / "07-closed.ppm", session.drain, stopped)
    width, height, pixels = parse_ppm(image)
    if (width, height) != (WIDTH, HEIGHT) or pixels != BACKGROUND * (width * height):
        raise OracleError("last-writer close did not leave a full background frame")
    (run["output"] / "timing-close.txt").write_text("".join(rows))


def capture_phase(""")
edit(path, """            assert_any_text(survivor, 1, b"local redraws: 2")
            log = session.log""",
     """            assert_any_text(survivor, 1, b"local redraws: 2")
            if address:
                mark = len(session.log)
                send_text(monitor, "z")
                capture_close(run, int(address, 16), mark)
            log = session.log""")
