#!/usr/bin/env python3
"""Actual more/man command host controls; no guest, PTY or protocol redesign."""
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
STUB = r'''
extern crate self as absd_runtime;
pub fn link_anchor() {}
pub mod terminal {
    pub struct Size { pub columns: u32, pub rows: u32 }
    pub fn size() -> Option<Size> {
        std::env::var_os("PAGER_MEASURED").map(|_| Size { columns: 100, rows: 12 })
    }
}
pub mod foreground {
    #[derive(Debug)] pub enum Error { Unavailable, Other }
    #[derive(Clone, Copy, PartialEq)] pub enum DataIntent { Unused, Data }
    #[derive(Clone, Copy)] pub enum InputKind { Terminal, Stream }
    #[derive(Clone, Copy)] pub struct Provenance { pub stdin: InputKind, pub stdout_terminal: bool, pub stderr_terminal: bool }
    pub struct Key(Vec<u8>);
    impl Key { pub fn as_bytes(&self) -> &[u8] { &self.0 } }
    pub struct Client { provenance: Provenance, intent: Option<DataIntent> }
    impl Client {
        pub fn connect() -> Result<Self, Error> {
            if std::env::var("PAGER_CONNECT").unwrap_or_default() == "unavailable" { return Err(Error::Unavailable); }
            let terminal = std::env::var("PAGER_STDOUT").unwrap_or_default() == "pty";
            let stdin = if std::env::var("PAGER_STDIN").unwrap_or_default() == "terminal" { InputKind::Terminal } else { InputKind::Stream };
            Ok(Self { provenance: Provenance { stdin, stdout_terminal: terminal, stderr_terminal: terminal }, intent: None })
        }
        pub fn provenance(&self) -> Provenance { self.provenance }
        pub fn acquire(&mut self, intent: DataIntent) -> Result<(), Error> {
            if std::env::var("PAGER_FORBID_KEYS").unwrap_or_default() == "1" { eprintln!("FORBIDDEN acquire"); std::process::exit(97); }
            if std::env::var("PAGER_ACQUIRE_REFUSE").unwrap_or_default() == "1" { return Err(Error::Other); }
            if self.intent.is_some_and(|previous| previous != intent) { return Err(Error::Other); }
            self.intent = Some(intent);
            if matches!(intent, DataIntent::Data) && matches!(self.provenance.stdin, InputKind::Terminal) { return Err(Error::Other); }
            Ok(())
        }
        pub fn next_key(&mut self) -> Result<Option<Key>, Error> {
            if std::env::var("PAGER_FORBID_KEYS").unwrap_or_default() == "1" { eprintln!("FORBIDDEN next_key"); std::process::exit(97); }
            let mut keys = std::env::var("PAGER_KEYS").unwrap_or_default();
            if keys.is_empty() { return Ok(None); }
            let byte = keys.remove(0) as u8;
            unsafe { std::env::set_var("PAGER_KEYS", keys); }
            Ok(Some(Key(vec![byte])))
        }
        pub fn release(&mut self) -> Result<(), Error> { Ok(()) }
    }
}
'''


def run(binary, args, env, stdin=b''):
    return subprocess.run([str(binary), *args], input=stdin, env={**os.environ, **env}, capture_output=True)


def main():
    with tempfile.TemporaryDirectory(prefix='absd-pager-host-') as temporary:
        work = Path(temporary)
        source = (ROOT / 'src/bin/more.rs').read_text().replace('#![feature(restricted_std)]', '')
        source = re.sub(r'#\[path\s*=\s*"../(pager|foreground_pager).rs"\]', lambda m: f'#[path="{ROOT}/src/{m[1]}.rs"]', source)
        source = source.replace('mod foreground;', 'mod foreground_pager;').replace('foreground::', 'foreground_pager::')
        source = '\n'.join(line for line in source.splitlines() if not line.startswith('//!'))
        (work / 'more.rs').write_text(STUB + source)
        binary = work / 'more'
        subprocess.run(['rustc', '+1.95.0', '--edition=2024', '-Adead_code', str(work / 'more.rs'), '-o', str(binary)], check=True)
        result = run(binary, ['--help'], {'PAGER_STDOUT': 'pty', 'PAGER_FORBID_KEYS': '1'})
        assert result.returncode == 0 and b'usage: more' in result.stdout, result
        result = run(binary, ['-'], {'PAGER_STDOUT': 'pipe', 'PAGER_FORBID_KEYS': '1'}, b'a\x00\nb')
        assert (result.returncode, result.stdout, result.stderr) == (0, b'a\x00\nb', b''), result
        result = run(binary, ['-n', '1', '-'], {'PAGER_STDOUT': 'pty', 'PAGER_KEYS': 'q'}, b'a\nb\n')
        assert result.returncode == 0 and result.stdout == b'a\n--More-- (1 lines; Space/Enter/q)\n', result
        result = run(binary, ['-'], {'PAGER_STDOUT': 'pty', 'PAGER_STDIN': 'terminal'}, b'a\n')
        assert result.returncode == 1 and b'keyboard' in result.stderr, result
        data = work / 'data'
        raw = bytes(range(256)) + b'\n'
        data.write_bytes(raw)
        for env in ({'PAGER_STDOUT': 'pipe'}, {'PAGER_CONNECT': 'unavailable'}):
            result = run(binary, [str(data)], env)
            assert result.returncode == 0 and result.stdout == raw, (env, result)
        result = run(binary, ['-n', '1', str(data)], {'PAGER_STDOUT': 'pipe'})
        assert result.returncode == 0 and result.stdout == raw
        lines_raw = b'1\n2\n3\n' * 30
        for env in ({'PAGER_STDOUT': 'pipe'}, {'PAGER_CONNECT': 'unavailable'}):
            forbid = {**env, 'PAGER_FORBID_KEYS': '1'}
            for args, stdin in ((['-n', '1', str(data)], b''), (['-n', '1'], lines_raw), ([], lines_raw)):
                result = run(binary, args, forbid, stdin)
                expected_out = raw if args and args[-1] == str(data) else lines_raw
                assert result.returncode == 0 and result.stdout == expected_out, (forbid, args, result)
        result = run(binary, ['-n', '1', str(data)], {'PAGER_STDOUT': 'pty', 'PAGER_FORBID_KEYS': '1'})
        assert result.returncode == 97 and b'FORBIDDEN acquire' in result.stderr, result

        lines = work / 'lines'
        lines.write_text('1\n2\n3\n4\n5\n')
        result = run(binary, ['-n', '2', str(lines)], {'PAGER_STDOUT': 'pty', 'PAGER_KEYS': ' \nq'})
        expected = (b'1\n2\n--More-- (2 lines; Space/Enter/q)\n'
                    b'3\n4\n--More-- (2 lines; Space/Enter/q)\n'
                    b'5\n--More-- (2 lines; Space/Enter/q)\n')
        assert result.returncode == 0 and result.stdout == expected, result

        for args, payload in (([str(lines), '-'], b'1\n2\n3\n4\n5\npipe\n'),
                              (['-', str(lines)], b'pipe\n1\n2\n3\n4\n5\n')):
            result = run(binary, args, {'PAGER_STDOUT': 'pty'}, b'pipe\n')
            assert (result.returncode, result.stdout, result.stderr) == (0, payload, b''), result

        result = run(binary, ['-B', '-n', '1', str(lines)],
                     {'PAGER_STDOUT': 'pty', 'PAGER_KEYS': ' b q'})
        prompt = b'--More-- (1 lines; Space/Enter/b/q)\n'
        assert (result.returncode, result.stdout, result.stderr) == (
            0, b'1\n' + prompt + b'2\n' + prompt + b'1\n' + prompt + b'2\n' + prompt, b''), result
        short_final = work / 'short-final'
        short_final.write_bytes(b'1\n2\n3')
        result = run(binary, ['-B', '-n', '2', str(short_final)],
                     {'PAGER_STDOUT': 'pty', 'PAGER_KEYS': ' b q'})
        prompt = b'--More-- (2 lines; Space/Enter/b/q)\n'
        assert (result.returncode, result.stdout, result.stderr) == (
            0, b'1\n2\n' + prompt + b'3\n' + prompt + b'1\n2\n' + prompt + b'3\n' + prompt, b''), result

        history = work / 'history'
        history.write_bytes(b''.join(f'row {i}\n'.encode() for i in range(10)))
        result = run(binary, ['-B', '-n', '1', str(history)],
                     {'PAGER_STDOUT': 'pty', 'PAGER_KEYS': ' ' * 9 + 'b' * 8 + 'q'})
        assert result.returncode == 0 and result.stdout.count(b'--Oldest retained page--') == 1, result
        assert result.stdout.count(b'row 1\n') == 1 and result.stdout.count(b'row 2\n') == 2, result
        result = run(binary, ['-B', '-'], {'PAGER_STDOUT': 'pipe', 'PAGER_FORBID_KEYS': '1'}, raw)
        assert (result.returncode, result.stdout) == (0, raw), result
        second = work / 'second'
        second.write_text('second must not appear\n')
        result = run(binary, ['-n', '1', str(lines), str(second)], {'PAGER_STDOUT': 'pty', 'PAGER_KEYS': 'q'})
        assert result.returncode == 0 and b'second must not appear' not in result.stdout
        assert result.stdout == b'1\n--More-- (1 lines; Space/Enter/q)\n', result

        long = work / 'long'
        long.write_bytes(b'x' * 160)
        result = run(binary, [str(long)], {'PAGER_STDOUT': 'pty'})
        assert result.returncode == 0 and len(result.stdout) == 162 and result.stdout[80:81] == b'\n' and result.stdout[161:162] == b'\n'

        result = run(binary, [str(lines)], {'PAGER_STDOUT': 'pty', 'PAGER_ACQUIRE_REFUSE': '1'})
        assert result.returncode == 1 and b'panicked' not in result.stderr
        result = run(binary, [str(work / 'absent')], {'PAGER_STDOUT': 'pipe'})
        assert result.returncode == 1
        result = run(binary, ['-n', '0', str(lines)], {'PAGER_STDOUT': 'pipe'})
        assert result.returncode == 2
        result = run(binary, ['-n', '1'], {'PAGER_STDOUT': 'pty', 'PAGER_KEYS': 'q'}, b'a\nb\n')
        assert result.returncode == 0 and result.stdout == b'a\n--More-- (1 lines; Space/Enter/q)\n', result
        result = run(binary, ['-n', '1'], {'PAGER_STDOUT': 'pty', 'PAGER_STDIN': 'terminal'}, b'a\n')
        assert result.returncode == 1

        man_root = work / 'share'
        (man_root / 'cat1').mkdir(parents=True)
        page = '1\n2\n3\n4\n5\n'
        (man_root / 'cat1/intro.0').write_text(page)
        (man_root / 'whatis').write_text('intro(1) - introduction to ABSD\n')
        man_source = (ROOT / 'src/bin/man.rs').read_text().replace('#![feature(restricted_std)]', '')
        man_source = man_source.replace('const ROOT: &str = "/share/man";', f'const ROOT: &str = "{man_root}";')
        man_source = re.sub(r'#\[path\s*=\s*"../(pager|foreground_pager).rs"\]', lambda m: f'#[path="{ROOT}/src/{m[1]}.rs"]', man_source)
        man_source = man_source.replace('mod foreground;', 'mod foreground_pager;').replace('foreground::', 'foreground_pager::')
        man_source = '\n'.join(line for line in man_source.splitlines() if not line.startswith('//!'))
        (work / 'man.rs').write_text(STUB + man_source)
        man = work / 'man'
        subprocess.run(['rustc', '+1.95.0', '--edition=2024', '-Adead_code', str(work / 'man.rs'), '-o', str(man)], check=True)
        result = run(man, ['intro'], {'PAGER_STDOUT': 'pipe'})
        assert result.returncode == 0 and result.stdout == page.encode(), result
        for env in ({'PAGER_STDOUT': 'pipe'}, {'PAGER_CONNECT': 'unavailable'}):
            result = run(man, ['intro'], {**env, 'PAGER_FORBID_KEYS': '1'})
            assert result.returncode == 0 and result.stdout == page.encode(), (env, result)
        result = run(man, ['-k', 'intro'], {'PAGER_STDOUT': 'pty'})
        assert result.returncode == 0 and result.stdout == b'intro(1) - introduction to ABSD\n'
        long_page = ''.join(f'{line}\n' for line in range(1, 22))
        (man_root / 'cat1/intro.0').write_text(long_page)
        result = run(man, ['intro'], {'PAGER_STDOUT': 'pty', 'PAGER_KEYS': 'q'})
        expected = ''.join(f'{line}\n' for line in range(1, 21)).encode() + b'--More-- (unknown size; Space/Enter/q)\n'
        assert result.returncode == 0 and result.stdout == expected, result
        measured = {'PAGER_STDOUT': 'pty', 'PAGER_KEYS': 'q', 'PAGER_MEASURED': '1'}
        for result in (run(man, ['intro'], measured), run(binary, ['-'], measured, long_page.encode())):
            expected = ''.join(f'{line}\n' for line in range(1, 11)).encode() + b'--More-- (10 lines; Space/Enter/q)\n'
            assert result.returncode == 0 and result.stdout == expected, result
        result = run(man, ['intro'], {'PAGER_STDOUT': 'pty', 'PAGER_ACQUIRE_REFUSE': '1'})
        assert result.returncode == 1
        result = run(man, ['nosuchpage'], {'PAGER_STDOUT': 'pipe'})
        assert result.returncode == 1
        print('MORE HOST CONTROLS PASS: raw stream, keyless pipe mode, interactive pages, quit, EOF, long lines, stdin intent and refusal statuses')
        print('MAN HOST CONTROLS PASS: selected pages, keyless pipe mode, interactive quit, unknown-size prompt, -k streaming and error statuses')


if __name__ == '__main__':
    main()
