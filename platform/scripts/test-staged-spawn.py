#!/usr/bin/env python3
"""Exercise the production bounded stream and owned-file/syscall adapters."""
import argparse
import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def std_error_test(refusal):
    """std's runtime-code table, as the std patch defines it, with the runtime's code: the spawn-right
    refusal is PermissionDenied and says so; a plain -1 keeps its generic text."""
    patch = (ROOT / 'patches/rust-1.95.0-absd-std.patch').read_text()
    section = patch.split('+++ b/library/std/src/sys/process/absd.rs\n', 1)[1].split('\ndiff --git ', 1)[0]
    source = '\n'.join(line[1:] for line in section.splitlines() if line.startswith('+'))
    start = source.index('fn error(code: i64) -> io::Error {')
    end = source.index('\n}\n', start) + 3
    return ('use std::io;\n' + source[start:end] + refusal.replace('pub const', 'const') + """
#[test]
fn spawn_right_refusal_is_named() {
    let e = error(SPAWN_NOT_PERMITTED);
    assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(e.to_string(), "this process has no spawn right: it was started without one (see process(7))");
}
#[test]
fn session_ceilings_are_named_with_their_stated_sizes() {
    for (code, kind, text) in [
        (SPAWN_SESSION_PROCESS_LIMIT, io::ErrorKind::QuotaExceeded, "this session is at its limit of 8 processes, counting its shell: wait for one to end (see process(7))"),
        (SPAWN_SESSION_LEASE_LIMIT, io::ErrorKind::QuotaExceeded, "this session is at its limit of 8 file-server leases, one per program with file access: wait for one to end (see process(7))"),
        (SPAWN_SESSION_PIPE_LIMIT, io::ErrorKind::QuotaExceeded, "this session is at its limit of 24 pipes for program input and output: wait for a program to end (see process(7))"),
        (SPAWN_SESSION_START_BUSY, io::ErrorKind::ResourceBusy, "another program in this session is starting, and a session starts one at a time: try again (see process(7))"),
    ] {
        let e = error(code);
        assert_eq!((e.kind(), e.to_string().as_str()), (kind, text));
    }
    // The sizes the texts state are the runtime's mapping conditions.
    assert_eq!((SESSION_PROCESS_LIMIT, SESSION_LEASE_LIMIT, SESSION_PIPE_LIMIT, SESSION_START_LIMIT), (8, 8, 24, 1));
    // The kernel's own capacity codes keep their generic text.
    assert_eq!(error(-11).kind(), io::ErrorKind::WouldBlock);
    assert_eq!(error(-12).kind(), io::ErrorKind::OutOfMemory);
}
#[test]
fn plain_rights_refusal_is_unchanged() {
    let e = error(-1);
    assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(e.to_string(), "ABSD I/O syscall failed");
    assert!(!error(-2).to_string().contains("spawn right"));
}
""")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args()
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.pop('RUSTFLAGS', None)
    env.pop('CARGO_ENCODED_RUSTFLAGS', None)
    tests = [('stream', ROOT / 'tests/staged_image.rs')]
    storage = (ROOT / 'runtime/src/storage.rs').read_text()
    process = (ROOT / 'runtime/src/process.rs').read_text()
    owned_file = storage[storage.index('pub(crate) struct ImageFile {'):
                         storage.index('/// The fixed maintenance-identity record')]
    kernel_adapter = process[process.index("struct KernelStaging<'a> {"):
                             process.index('/// Whether `std::process` goes through')]
    constants = '\n'.join(re.findall(r'^const SYS_SPAWN_(?:BEGIN|LOAD|COMMIT|ABORT|CONSTRUCT|ATTACH): u64 = \d+;$', process, re.M))
    assert len(constants.splitlines()) == 6, 'all actual syscall constants are required'
    refusal = re.findall(r'^pub const SPAWN_NOT_PERMITTED: i64 = -\d+;$', process, re.M)
    assert len(refusal) == 1, 'the spawn-right refusal code is required'
    constants += '\n' + refusal[0]
    ceilings = re.findall(r'^pub const (?:SPAWN_SESSION_[A-Z_]+: i64 = -\d+|SESSION_[A-Z_]+_LIMIT: u64 = \d+);$', process, re.M)
    assert len(ceilings) == 8, 'the session-ceiling codes and their stated sizes are required'
    refusal = refusal + ceilings
    fixture = (ROOT / 'tests/fixtures/staged_spawn_adapters.rs').read_text()
    fixture = fixture.replace('// PRODUCTION_MODULE', '#[path = ' + repr(str(ROOT / 'runtime/src/staged_image.rs')).replace("'", '"') + ']\nmod staged_image;\n#[path = ' + repr(str(ROOT / 'runtime/src/process_profile.rs')).replace("'", '"') + ']\nmod process_profile;')
    fixture = fixture.replace('// PRODUCTION_IMAGE_FILE', owned_file)
    construction = (ROOT / 'runtime/src/construction.rs').read_text()
    usage = construction[construction.index('/// The kernel\'s `FSD_ACCOUNT_USAGE_V1` selector'):
                         construction.index('#[must_use]\npub struct ConstructionScope')]
    fixture = fixture.replace('// PRODUCTION_ACCOUNT_USAGE', usage)
    fixture = fixture.replace('// PRODUCTION_KERNEL_ADAPTER', constants + '\n' + kernel_adapter)
    adapter = work / 'adapters.rs'
    adapter.write_text(fixture)
    tests.append(('adapters', adapter))
    std_error = work / 'std_error.rs'
    std_error.write_text(std_error_test('\n'.join(refusal)))
    tests.append(('std-error', std_error))
    for name, source in tests:
        output = work / name
        subprocess.run(['rustc', '+1.95.0', '--edition=2024', '--test', str(source), '-o', str(output)], env=env, check=True)
        subprocess.run([str(output), '--test-threads=1'], env=env, check=True)
    print('ABSD STAGED SPAWN HOST TEST OK', flush=True)


if __name__ == '__main__':
    main()
