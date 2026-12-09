#!/usr/bin/env python3
"""Host CLI regressions for the installed native file commands."""
import pathlib
import select
import resource
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
STUB = """
extern crate self as absd_runtime;
pub fn link_anchor() {}
pub mod fsd {
    pub struct Space {
        pub block_bytes: u32, pub data_blocks: u32, pub free_blocks: u32,
        pub filesystem_id: u64, pub commit: u64,
    }
    pub struct Mount { pub path: Vec<u8>, pub writable: bool }
    pub fn space() -> Result<Space, i64> {
        if std::env::var_os("REFUSE").is_some() { return Err(-13); }
        Ok(Space { block_bytes: 4096, data_blocks: 1024, free_blocks: 384,
                   filesystem_id: 1, commit: 5 })
    }
    pub fn mounts() -> Result<Vec<Mount>, i64> {
        Ok(vec![Mount { path: b"/tmp".to_vec(), writable: true },
                Mount { path: b"/bin".to_vec(), writable: false }])
    }
}
"""

RESTRICTED_STD = (
    "#![feature(restricted_std)]",
    '#![cfg_attr(target_os = "absd", feature(restricted_std))]',
)


def build(name, work):
    # Keep relative Rust module paths anchored to the actual command tree.
    source = (ROOT / "src/bin" / f"{name}.rs").read_text()
    source = source.replace('"../', f'"{ROOT / "src"}/')
    # restricted_std is a target-only feature; drop either spelling so no
    # inner attribute lands after the prepended STUB.
    source = "\n".join(line for line in source.splitlines()
                       if not line.startswith("//!")
                       and line.strip() not in RESTRICTED_STD)
    path = work / f"{name}.rs"
    path.write_text(STUB + source)
    binary = work / name
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", str(path), "-o", str(binary)], check=True)
    return binary


def check(work):
    def run(*args, data=b"", **kwargs):
        return subprocess.run([str(work / args[0]), *args[1:]], cwd=work,
                              input=data, capture_output=True, **kwargs)

    (work / "-record").write_bytes(b"a\nb\nc")
    # A plus-prefixed count is a plain count for head; for tail it is the
    # 1-based line or byte to start from (POSIX), so +1 prints everything.
    for name, line, byte, plus in (("head", b"a\n", b"a", b"a\n"),
                                   ("tail", b"c", b"c", b"a\nb\nc")):
        result = run(name, "--help")
        assert result.returncode == 0 and name.encode() in result.stdout, result
        for args, expected in ((("-n1", "--", "-record"), line),
                               (("-c", "1", "-"), byte),
                               (("-n", "+1", "-"), plus)):
            result = run(name, *args, data=b"a\nb\nc")
            assert (result.returncode, result.stdout, result.stderr) == (0, expected, b""), result
        for count in ("++1", "+-1", "+", "-1", "+ 1"):
            result = run(name, "-n", count)
            assert result.returncode == 2 and b"invalid count" in result.stderr, result
        result = run(name, "-n", "xyz")
        assert result.returncode == 2 and b"xyz" in result.stderr, result
        result = run(name, "absent", "-record")
        assert result.returncode == 1 and b"absent" in result.stderr and b"c" in result.stdout, result
        assert (b"==> absent <==" in result.stdout) == (name == "tail"), result
    for args, expected in ((("-n", "+2"), b"b\nc"), (("-n+3",), b"c"), (("-n", "+4"), b""),
                           (("-n", "+0"), b"a\nb\nc"), (("-n", "+1"), b"a\nb\nc"),
                           (("-c", "+1"), b"a\nb\nc"), (("-c", "+0"), b"a\nb\nc"),
                           (("-c+4",), b"\nc"), (("-c", "+5"), b"c"), (("-c", "+6"), b""),
                           (("-c", "+99"), b"")):
        for operand in ((), ("--", "-record")):
            result = run("tail", *args, *operand, data=b"a\nb\nc")
            assert (result.returncode, result.stdout, result.stderr) == (0, expected, b""), (
                args, operand, result)
    assert run("head", "-c", "+2", data=b"a\nb\nc").stdout == b"a\n"
    data = b"ab\n" * 5000 + b"x" * 9000 + b"\nlast"
    for args, expected in ((("-n2",), b"x" * 9000 + b"\nlast"),
                           (("-c8193",), data[-8193:]),
                           (("-n0",), b""), (("-c0",), b""),
                           (("-n1",), b"last")):
        result = run("tail", *args, data=data)
        assert (result.returncode, result.stdout) == (0, expected), args
    (work / "long").write_bytes(data)
    for count, expected in (("-n2", b"x" * 9000 + b"\nlast"), ("-c8193", data[-8193:]),
                            ("-n+5001", b"x" * 9000 + b"\nlast"), ("-n+5002", b"last"),
                            ("-n+2", data[3:]), ("-c+15002", data[15001:])):
        result = run("tail", count, "long")
        assert (result.returncode, result.stdout) == (0, expected), result
        result = run("tail", count, data=data)
        assert (result.returncode, result.stdout) == (0, expected), result

    # A stream much larger than the process's memory budget still has a tiny tail.
    def limit_memory():
        resource.setrlimit(resource.RLIMIT_AS, (32 << 20, 32 << 20))

    with (work / "large-input").open("w+b") as stream:
        stream.seek(64 << 20)
        stream.write(b"last")
        stream.seek(0)
        result = subprocess.run([str(work / "tail"), "-c4", "-"], stdin=stream,
                                capture_output=True, preexec_fn=limit_memory, timeout=10)
        assert (result.returncode, result.stdout, result.stderr) == (0, b"last", b""), result

    if pathlib.Path("/dev/full").exists():
        with open("/dev/full", "wb") as full:
            for name in ("head", "tail"):
                result = subprocess.run([str(work / name)], input=b"unterminated", stdout=full,
                                        stderr=subprocess.PIPE)
                assert result.returncode == 1 and b"standard output" in result.stderr, result

    growing = work / "growing"
    growing.write_bytes(b"old\nlast\n")
    follower = subprocess.Popen([str(work / "tail"), "-n1", "-f", str(growing)],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def followed(expected):
        assert select.select([follower.stdout], [], [], 3)[0], "tail -f timed out"
        assert follower.stdout.readline() == expected

    try:
        followed(b"last\n")
        with growing.open("ab") as file:
            file.write(b"later\n")
        followed(b"later\n")
        growing.write_bytes(b"x\n")
        followed(b"x\n")
        growing.rename(work / "moved")
        growing.write_bytes(b"new object\n")
        with (work / "moved").open("ab") as file:
            file.write(b"same object\n")
        followed(b"same object\n")
    finally:
        follower.terminate()
        follower.communicate(timeout=3)
    for args in (("-f",), ("-f", "-"), ("-f", "long", "growing")):
        result = run("tail", *args)
        assert result.returncode == 2 and b"one named file" in result.stderr, result
    assert run("head", "-f", "long").returncode == 2

    (work / "prefix").write_bytes(b"partial")
    (work / "suffix").write_bytes(b" suffix\n\nnext\n")
    result = run("cat", "-n", "prefix", "suffix", "-", data=b"end")
    assert (result.returncode, result.stdout) == (
        0, b"     1\tpartial suffix\n     2\t\n     3\tnext\n     4\tend"), result
    result = run("cat", "-nb", "prefix", "suffix")
    assert (result.returncode, result.stdout) == (
        0, b"     1\tpartial suffix\n\n     2\tnext\n"), result
    result = run("cat", "prefix", "suffix", "-", data=b"\x00")
    assert (result.returncode, result.stdout) == (0, b"partial suffix\n\nnext\n\x00"), result
    (work / "long-operand").write_bytes(b"x" * 4096)
    result = run("cat", "-b", "long-operand", "-", data=b"y\n\nz")
    assert (result.returncode, result.stdout) == (
        0, b"     1\t" + b"x" * 4096 + b"y\n\n     2\tz"), result
    result = run("wc", "-lc", "--", "-record", "-", data=b"ab\n")
    assert (result.returncode, result.stdout, result.stderr) == (
        0, b"2 5 -record\n1 3 -\n3 8 total\n", b""), result
    result = run("wc", "-c", "-", "-", data=b"bytes")
    assert (result.returncode, result.stdout) == (0, b"5 -\n0 -\n5 total\n"), result

    result = run("wc", "-lmc", "-", data=b"x" * 4095 + "é\n".encode())
    assert (result.returncode, result.stdout) == (0, b"   1 4097 4098 -\n"), result
    for data in (b"a\xff", b"a\xe2\x82"):
        result = run("wc", "-m", data=data)
        assert result.returncode == 1 and b"UTF-8" in result.stderr and not result.stdout, result
        assert run("wc", "-c", data=data).stdout == f"{len(data)}\n".encode()
    assert run("wc", "-w", data=b"a\vb\n").stdout == b"2\n"

    result = run("head", "-n1", "-", "-", data=b"one\ntwo\nthree\n")
    assert result.returncode == 0 and result.stdout.endswith(b"==> standard input <==\ntwo\n"), result
    for args, fields in (((), [b"4096", b"2560", b"1536"]),
                         (("-h",), [b"4.0M", b"2.5M", b"1.5M"])):
        result = run("df", *args)
        assert result.returncode == 0, result
        assert result.stdout.splitlines()[1].split()[1:] == fields + [b"63%", b"5"], result
        assert [line.split() for line in result.stdout.splitlines()[-2:]] == [
            [b"/bin", b"ro"], [b"/tmp", b"rw"]], result
    result = run("df", "-h", env={"REFUSE": "1"})
    assert result.returncode == 1 and not result.stdout and b"refused" in result.stderr, result


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="absd-file-commands-") as temporary:
        work = pathlib.Path(temporary)
        for name in ("head", "tail", "df", "cat", "wc"):
            build(name, work)
        check(work)
    print("file-command host CLI controls passed")
