"""Run the managed editor through a real Linux PTY and the test ABI facade."""
import errno
import fcntl
import os
from pathlib import Path
import pty
import select
import struct
import subprocess
import sys
import termios
import time

EDITOR = Path(sys.argv[1]).resolve(strict=True)
WORK = Path(sys.argv[2]).resolve(strict=True)
MODE = termios.ICANON | termios.ECHO | termios.ISIG


def edit(label, exercise, flags=None, *, epoch_mtime=False, absent=False):
    path = WORK / label
    path.mkdir()
    document = path / "document"
    if not absent:
        document.write_bytes(b"old content longer than the replacement\n")
    if epoch_mtime:
        os.utime(document, ns=(0, 0))
        assert document.stat().st_mtime_ns == 0
    master, slave = pty.openpty()
    saved = termios.tcgetattr(slave)
    assert saved[3] & MODE == MODE
    def resize(rows, columns):
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, columns, 0, 0))

    resize(26, 79)
    env = dict(os.environ, EXINIT="")
    env.update(flags or {})
    env["NEATVI_TEST_KEY_FD"] = str(slave)
    output = bytearray()

    def receive(remaining):
        if select.select([master], [], [], min(0.05, remaining))[0]:
            try:
                output.extend(os.read(master, 65536))
            except OSError as error:
                if error.errno != errno.EIO:
                    raise

    def until(predicate):
        deadline = time.monotonic() + 4
        while not predicate():
            remaining = deadline - time.monotonic()
            assert remaining > 0, (label, bytes(output[-700:]))
            receive(remaining)

    # Keep the pipe open and empty. A libc read cannot turn unexpected
    # stdin use into a successful EOF fallback.
    stdin_read, stdin_hold = os.pipe()
    child = None
    try:
        child = subprocess.Popen([EDITOR, document], cwd=path, env=env,
                                 stdin=stdin_read, stdout=slave, stderr=slave,
                                 pass_fds=(slave,))
        exercise(child, document, lambda data: os.write(master, data), output,
                 until, lambda: termios.tcgetattr(slave)[3] & MODE == 0, resize)
        assert termios.tcgetattr(slave) == saved
    finally:
        if child is not None and child.poll() is None:
            child.kill()
            child.wait(timeout=4)
        for descriptor in (stdin_read, stdin_hold, master, slave):
            os.close(descriptor)


def save(child, document, send, out, until, active, resize):
    until(active)
    send(b"ccM")
    until(lambda: b"M" in out)
    assert child.poll() is None
    send(b"\x1b\x0c")
    send(b":!touch sentinel\r")
    until(lambda: b"external commands unavailable" in out)
    send(b":w !touch sentinel\r")
    until(lambda: b"shell filters unavailable" in out)
    send(b":r !touch sentinel\r")
    send(b":make\r")
    send(b":rk a /tmp/nonexistent\r")
    until(lambda: b"LSP unavailable" in out)
    send(b":wq\r")
    assert child.wait(timeout=4) == 0
    assert document.read_bytes() == b"M\n"
    assert not document.with_name("sentinel").exists()


def save_existing_at_epoch(child, document, send, out, until, active, resize):
    until(active)
    send(b"ccnew text\x1b")
    until(lambda: b"\x1b[Knew text \x1b[K" in out)
    existing = document.with_name(".neatvi-save-00")
    existing.write_bytes(b"existing sibling\n")
    send(b":wq\r")
    until(lambda: child.poll() is not None or b"write failed:" in out)
    assert b"write failed:" not in out, bytes(out)
    assert child.wait(timeout=4) == 0
    assert document.read_bytes() == b"new text\n"
    assert {p.name for p in document.parent.glob(".neatvi-save-*")} == {existing.name}
    assert existing.read_bytes() == b"existing sibling\n"


def save_new_document_twice(child, document, send, out, until, active, resize):
    until(active)
    send(b"ione\x1b:w\r")
    until(lambda: document.exists() and document.read_bytes() == b"one\n")
    send(b"otwo\x1b:w\r")
    until(lambda: b"write failed:" in out or document.read_bytes() == b"one\ntwo\n")
    assert b"write failed:" not in out, bytes(out[-300:])
    # A later save still refuses bytes this editor did not write.
    document.write_bytes(b"one\nTWO\n")
    send(b"othree\x1b:w\r")
    until(lambda: b"write failed: file changed" in out)
    assert document.read_bytes() == b"one\nTWO\n"
    # A forced save writes in place and becomes the next baseline.
    offset = len(out)
    send(b":w!\r")
    until(lambda: document.read_bytes() == b"one\ntwo\nthree\n")
    send(b"ofour\x1b:wq\r")
    until(lambda: child.poll() is not None or b"write failed:" in out[offset:])
    assert b"write failed:" not in out[offset:], bytes(out[-300:])
    assert child.wait(timeout=4) == 0
    assert document.read_bytes() == b"one\ntwo\nthree\nfour\n"
    assert not list(document.parent.glob(".neatvi-save-*"))


def refuse_changed_epoch_document(child, document, send, out, until, active, resize):
    until(active)
    until(lambda: b"old content longer than the replacement" in out)
    send(b"ccnew text\x1b")
    until(lambda: b"\x1b[Knew text \x1b[K" in out)
    document.write_bytes(b"alt content longer than the replacement\n")
    os.utime(document, ns=(0, 0))
    send(b":wq\r")
    until(lambda: child.poll() is not None or b"write failed:" in out)
    assert child.poll() is None and b"write failed:" in out
    assert document.read_bytes() == b"alt content longer than the replacement\n"
    send(b":q!\r")
    assert child.wait(timeout=4) == 0
    assert document.read_bytes() == b"alt content longer than the replacement\n"
    assert not list(document.parent.glob(".neatvi-save-*"))


def refuse_replaced_epoch_document(child, document, send, out, until, active, resize):
    until(active)
    until(lambda: b"old content longer than the replacement" in out)
    send(b"ccnew text\x1b")
    until(lambda: b"\x1b[Knew text \x1b[K" in out)
    replacement = document.with_name("replacement")
    replacement.write_bytes(document.read_bytes())
    os.utime(replacement, ns=(0, 0))
    identity = replacement.stat().st_ino
    os.replace(replacement, document)
    send(b":wq\r")
    until(lambda: child.poll() is not None or b"write failed:" in out)
    assert child.poll() is None and b"write failed:" in out
    assert document.stat().st_ino == identity
    send(b":q!\r")
    assert child.wait(timeout=4) == 0
    assert document.stat().st_ino == identity
    assert document.read_bytes() == b"old content longer than the replacement\n"
    assert not list(document.parent.glob(".neatvi-save-*"))


def refuse_failed_save_sync(child, document, send, out, until, active, resize):
    until(active)
    until(lambda: b"old content longer than the replacement" in out)
    send(b"ccnew text\x1b")
    until(lambda: b"\x1b[Knew text \x1b[K" in out)
    send(b":wq\r")
    until(lambda: child.poll() is not None or b"write failed: cannot stage file" in out)
    assert child.poll() is None and b"write failed: cannot stage file" in out
    assert document.read_bytes() == b"old content longer than the replacement\n"
    assert not list(document.parent.glob(".neatvi-save-*"))
    send(b":q!\r")
    assert child.wait(timeout=4) == 0


def refuse(child, document, send, out, until, active, resize):
    until(lambda: b"managed terminal enter failed (-16)" in out)
    assert child.wait(timeout=4) == 1
    assert not active()
    assert not document.with_name("sentinel").exists()
    assert document.read_bytes() == b"old content longer than the replacement\n"


def lost_restore(child, document, send, out, until, active, resize):
    until(active)
    send(b":q\r")
    until(lambda: b"managed terminal restore failed (-110)" in out)
    assert child.wait(timeout=4) == 1
    assert document.read_bytes() == b"old content longer than the replacement\n"


def redraw_after_resize(child, document, send, out, until, active, resize):
    until(lambda: b"\x1b[26;1H" in out)
    for rows, columns in [(14, 40), (32, 96)]:
        resize(rows, columns)
        offset = len(out)
        send(b"\x0c")
        expected = f"\x1b[{rows};1H".encode()
        region = f"\x1b[1;{rows - 1}r".encode()
        until(lambda: region in out[offset:] and expected in out[offset:])
        assert active()
    send(b":q\r")
    assert child.wait(timeout=4) == 0


edit("resize", redraw_after_resize)
edit("save", save)
edit("save-existing-at-epoch", save_existing_at_epoch, epoch_mtime=True)
edit("save-new-document-twice", save_new_document_twice, {"NEATVI_TEST_UNCLOCKED": "1"}, absent=True)
edit("refuse-changed-epoch-document", refuse_changed_epoch_document, epoch_mtime=True)
edit("refuse-replaced-epoch-document", refuse_replaced_epoch_document, epoch_mtime=True)
edit("refuse-failed-save-sync", refuse_failed_save_sync,
     {"NEATVI_TEST_SAVE_SYNC_FAIL": "1"}, epoch_mtime=True)
edit("refusal", refuse, {"NEATVI_TEST_DENY": "1", "EXINIT": "w! sentinel"})
edit("lost-restore", lost_restore, {"NEATVI_TEST_LOST_RESTORE": "1"})
assert subprocess.run([EDITOR, "-s"], capture_output=True).returncode == 2
assert subprocess.run([EDITOR, "-e"], capture_output=True).returncode == 2
print("NEATVI MANAGED PTY PASS resize, positive and zero-time saves, repeated saves of a new zero-time "
      "document, changed bytes and identity refusal, "
      "failed sync and abort, external actions, options and restore failures")
