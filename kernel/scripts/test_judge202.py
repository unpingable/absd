#!/usr/bin/env python3
"""Hostile host tests for judge202.py (no QEMU). Run: python3 -I test_judge202.py
The judge under test is $JUDGE202 (default: judge202.py beside this file), run
as a subprocess so a mutant copy is exercised exactly as the real one.

Fixtures are synthesized in the formats observed in retained native evidence
(merge34-206/native/p202-latest: J1 journal records split at arbitrary byte
boundaries, init EXTERNAL OUTPUT CHUNK hex framing, /var/log/sshd lines).
After the native run, test_real_evidence() also mutates copies of the real
case directories (set REAL202=<dir containing button/ and ssh/>).
"""
import json
import os
import pathlib
import secrets
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
JUDGE = pathlib.Path(os.environ.get('JUDGE202', HERE / 'judge202.py'))


def esc(s):
    return s.replace('\\', '\\x5c').replace('\n', '\\x0a')


class Journal:
    def __init__(self, boot):
        self.boot, self.seq, self.k = boot, 0, 0

    def rec(self, source, message, kseq=True):
        self.seq += 1
        self.k += 1
        return f'J1 {self.boot} {self.seq} {1000 + self.seq} 6 {source} {self.k if kseq else "-"} 0 {message}\n'

    def kernel(self, line):
        return self.rec('kernel', line)

    def svc(self, name, pid, stream, payload, cut=None):
        """One service write, split into records of at most `cut` bytes."""
        payload = esc(payload)
        parts = [payload] if not cut else [payload[i:i + cut] for i in range(0, len(payload), cut)]
        # never split inside an escape
        out, carry = [], ''
        for p in parts:
            p = carry + p
            carry = ''
            if '\\' in p[-3:]:
                at = p.rindex('\\')
                p, carry = p[:at], p[at:]
            out.append(self.rec(f'service.{name}', f'pid={pid} stream={stream} {p}', kseq=False))
        if carry:
            out.append(self.rec(f'service.{name}', f'pid={pid} stream={stream} {carry}', kseq=False))
        return ''.join(out)


def chunks(text, offset=0):
    b = text.encode()
    return ''.join(f'EXTERNAL OUTPUT CHUNK offset={offset + i:016x} data={b[i:i + 96].hex()}\n' for i in range(0, len(b), 96))


def boot_text(trigger, boot, restart, nonce):
    """(serial, journal current, sshd.log) for one boot."""
    j = Journal(boot)
    seq = 2 if restart else 1
    prev = 'ended' if restart else 'none'
    key = 'PRESENT' if restart else 'GENERATED'
    fsd = (f'FSD HOST KEY {key} path=/ssh/host_ed25519_seed\nFSD SWEEP scratch_removed=0\n'
           f'RELEASE OK release=dev\nFSD RECOVERY seq={seq} streak=0 previous={prev}\n'
           f'FSD STORAGE FENCE fence=none previous={prev} assessed={prev}\n'
           f'FSD READY channels=20 slots=18 fs_seq=551 formatted=false fs_objects=145\n')
    listen = 'SSH RECOVERY streak=0\nSSH LISTENING port=22 authorized_keys=1 preauth_per_source=2\n'
    jr = j.rec('collector', 'collector started/restarted', kseq=False)
    jr += j.kernel('ABSD KERNEL BOOT') + j.kernel('ACPI POWER BUTTON ARMED mechanism=fixed delivery=bsp-poll')
    jr += j.svc('fsd', 2, 'stdout', fsd, cut=70)
    jr += j.svc('sshd', 3, 'stdout', listen, cut=40)
    sshd = ['SSH LISTENING port=22 authorized_keys=1 preauth_per_source=2', 'conn 1: from 10.0.2.2:40000',
            'conn 1: exec "echo button-ready"']
    serial = ('ABSD KERNEL BOOT\nACPI POWER BUTTON ARMED mechanism=fixed delivery=bsp-poll\n' + fsd
              + 'EXTERNAL OUTPUT BEGIN encoding=hex\n' + chunks(listen)
              + '\nABSD local console 1 | Ctrl-] 1/2 switch\n')
    if not restart:
        jr += j.svc('sshd', 3, 'stdout', 'sshd: conn 2: exec "echo ' + nonce + ' > /home/operator/canary-202"\n')
        if trigger == 'button':
            jr += j.kernel('ACPI POWER BUTTON event=fixed request=halt')
            jr += j.rec('acpi.button', 'fixed-power-button halt')
            stderr = ('SSH POWER BUTTON request=halt accepted=true\nSSH SHUTDOWN REQUESTED action=halt connections=0\n'
                      'SSH SHUTDOWN COMPLETE action=halt connections=0 children_started=3 tcp_closing=0\n')
            sshd += ['SSH POWER BUTTON request=halt accepted=true']
        else:
            jr += j.svc('sshd', 3, 'stdout', 'sshd: conn 4: machine request "halt"\n')
            stderr = ('SSH SHUTDOWN REQUESTED action=halt connections=1\n'
                      'SSH SHUTDOWN COMPLETE action=halt connections=1 children_started=3 tcp_closing=0\n')
            sshd += ['conn 4: machine request "halt"']
        jr += j.svc('sshd', 3, 'stderr', stderr, cut=60)
        sshd += ['SSH SHUTDOWN REQUESTED action=halt connections=0', 'SSH SHUTDOWN COMPLETE action=halt connections=0 children_started=3 tcp_closing=0']
    jr += j.kernel('USER EXIT pid=3 status=0')
    jr += j.svc('logd', 4, 'stdout', f'JOURNAL DRAIN disposition=flushed journal boot={boot} error=None\n')
    jr += j.svc('fsd', 2, 'stdout', 'FSD STOPPED served=220 commits=61\n')
    serial += ('USER EXIT pid=2 status=0\nFILE SERVER OUTCOME pid=2 status=0\n'
               'SERVED SHUTDOWN action=halt worker_status=0 file_server_status=0 orphans_reaped=0 drained=true\n'
               f'JOURNAL DRAIN disposition=flushed journal boot={boot} collector_pid=Some(6) written=107 flushed=107 error=None\n'
               f'FSD FINALIZED boot={boot}\nSERVED SHUTDOWN FINALIZED status=0\nUSERSPACE BOOTSTRAP OK\n'
               'DURABLE WORKLOAD OK\nABSD BOOT OK\nACPI S5 POWEROFF pm1a=0x604 slp-typa=0 pm1b=0x0 slp-typb=0\n')
    return serial, jr, ''.join(f'2026-11-10T16:00:00Z sshd: {l}\n' for l in sshd)


def make_case(root, trigger):
    d = pathlib.Path(root) / trigger
    (d / 'boot1').mkdir(parents=True)
    (d / 'boot2').mkdir()
    b1, b2, nonce = secrets.token_hex(16), secrets.token_hex(16), secrets.token_hex(16)
    s1, j1, l1 = boot_text(trigger, b1, False, nonce)
    s2, j2, l2 = boot_text(trigger, b2, True, nonce)
    (d / 'boot1.serial').write_text(s1)
    (d / 'boot2.serial').write_text(s2)
    for n in ('journal.previous.0', 'journal.previous', 'journal.current.0'):
        (d / 'boot1' / n).write_text('')     # FSD pre-creates them empty
        (d / 'boot2' / n).write_text('')
    (d / 'boot1/journal.current').write_text(j1)
    (d / 'boot1/sshd.log').write_text(l1)
    (d / 'boot1/canary').write_text(nonce + '\n')
    (d / 'boot2/journal.previous').write_text(j1)
    (d / 'boot2/journal.current').write_text(j2)
    (d / 'boot2/sshd.log').write_text(l1 + l2)
    (d / 'boot2/canary').write_text(nonce + '\n')
    reply = ({'qmp': ['system_powerdown']} if trigger == 'button' else
             {'status': 0, 'stdout': 'ABSD is going down for halt: sessions are told and end, the file server commits and stops, then the machine halts.\n'})
    (d / 'run.json').write_text(json.dumps({
        'profile': 'local-console', 'trigger': trigger, 'nonce': nonce, 'boot1_qemu': 0, 'boot2_qemu': 0,
        'host_key_boot1': 'ssh-ed25519 AAAAfixture', 'host_key_boot2': 'ssh-ed25519 AAAAfixture',
        'canary_write': {'status': 0}, 'canary_read_boot1': nonce + '\n', 'canary_read_boot2': nonce + '\n',
        'trigger_reply': reply}))
    publish_capture(d)
    return d


CAPTURE_FILES = {
    'journal.previous.0': '/var/log/journal/previous.0',
    'journal.previous': '/var/log/journal/previous',
    'journal.current.0': '/var/log/journal/current.0',
    'journal.current': '/var/log/journal/current',
    'sshd.log': '/var/log/sshd', 'fsd.log': '/var/log/fsd',
    'canary': '/home/operator/canary-202',
}


def publish_capture(d):
    """Synthetic/owned-copy producer step, never called by the judge runner.
    Publish existing collector records truthfully after fixture edits."""
    for boot in ('boot1', 'boot2'):
        rows = []
        for name, path in CAPTURE_FILES.items():
            f = d / boot / name
            size = str(len(f.read_bytes())) if f.exists() else 'ABSENT'
            rows.append(f'{name}\t{path}\t{size}')
        (d / f'{boot}.extract.tsv').write_text('\n'.join(rows) + '\n')


def run_judge(d):
    p = subprocess.run([sys.executable, '-I', str(JUDGE), str(d)], capture_output=True, text=True)
    return p.returncode, p.stdout


def edit(path, old, new, count=1):
    text = path.read_text()
    assert text.count(old) >= 1, (path, old)
    path.write_text(text.replace(old, new) if count is None else text.replace(old, new, count))


def edit_journal(path, old, new):
    """Replace text in the reconstructed service stream although records
    split it at arbitrary byte boundaries (escaped form). Other files: edit()."""
    if not path.name.startswith('journal.'):
        return edit(path, old, new)
    lines = path.read_text().splitlines(keepends=True)
    heads, payloads, keys = [], [], []
    for l in lines:
        f = l.rstrip('\n').split(' ', 8)
        msg = f[8] if len(f) > 8 else ''
        if f[5].startswith('service.') and msg.startswith('pid=') and ' stream=' in msg:
            pid, stream, body = msg.split(' ', 2) if msg.count(' ') >= 2 else (msg.split(' ') + [''])[:3]
            heads.append(' '.join(f[:8]) + f' {pid} {stream} ')
            keys.append((f[5], pid, stream))
            payloads.append(body)
        else:
            heads.append(l.rstrip('\n'))
            keys.append(None)
            payloads.append(None)
    done = False
    for key in {k for k in keys if k}:
        idx = [i for i, k in enumerate(keys) if k == key]
        joined = ''.join(payloads[i] for i in idx)
        at = joined.find(esc(old))
        if at < 0:
            continue
        owner = []
        for i in idx:
            owner += [i] * len(payloads[i])
        chars = {i: list(payloads[i]) for i in idx}
        offs, pos = {}, 0
        for i in idx:
            offs[i] = pos
            pos += len(payloads[i])
        span = range(at, at + len(esc(old)))
        first = owner[at]
        for c in reversed(span):
            i = owner[c]
            del chars[i][c - offs[i]]
        chars[first][at - offs[first]:at - offs[first]] = list(esc(new))
        for i in idx:
            payloads[i] = ''.join(chars[i])
        done = True
    assert done, (path, old)
    path.write_text(''.join((h + p if p is not None else h) + '\n' for h, p in zip(heads, payloads)))


def drop_lines(path, needle):
    lines = path.read_text().splitlines(keepends=True)
    kept = [l for l in lines if needle not in l]
    assert len(kept) < len(lines), (path, needle)
    path.write_text(''.join(kept))


def renumber(path):
    """Restore contiguous journal sequence numbers after a hostile edit, so
    the edit is judged on its content, not caught by the contiguity guard."""
    out = []
    for n, l in enumerate(path.read_text().splitlines(keepends=True), 1):
        f = l.split(' ', 3)
        out.append(' '.join([f[0], f[1], str(n), f[3]]))
    path.write_text(''.join(out))


def sync_previous(d):
    """Keep the restart's previous set equal to boot1's journal so a
    journal-only hostile fixture isolates the JOURNAL judgment."""
    if (d / 'boot2').exists():
        (d / 'boot2/journal.previous').write_bytes((d / 'boot1/journal.current').read_bytes())


def set_run(d, **kw):
    r = json.loads((d / 'run.json').read_text())
    r.update(kw)
    (d / 'run.json').write_text(json.dumps(r))


def add_serial_diagnostics(d, trigger):
    s = (d / 'boot1.serial').read_text()
    extra = ('ACPI POWER BUTTON event=fixed request=halt\n' + chunks(
        'SSH POWER BUTTON request=halt accepted=true\nSSH SHUTDOWN REQUESTED action=halt connections=0\n'
        'SSH SHUTDOWN COMPLETE action=halt connections=0 children_started=3 tcp_closing=0\n', 4096)
             if trigger == 'button' else chunks(
        'sshd: conn 4: machine request "halt"\nSSH SHUTDOWN REQUESTED action=halt connections=1\n'
        'SSH SHUTDOWN COMPLETE action=halt connections=1 children_started=3 tcp_closing=0\n', 4096))
    (d / 'boot1.serial').write_text(s.replace('USER EXIT pid=2 status=0\n', extra + 'USER EXIT pid=2 status=0\n', 1))


class Base(unittest.TestCase):
    trigger = 'button'

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = make_case(self.tmp.name, self.trigger)

    def tearDown(self):
        self.tmp.cleanup()

    def assertStatus(self, want, why):
        status, out = run_judge(self.d)
        self.assertEqual(status, want, f'{why}\n{out}')
        return out

    def fails(self, why, judgment):
        out = self.assertStatus(1, why)
        self.assertIn(f'{judgment} FAIL', out, out)
        self.assertIn('outcome=FAIL', out)


class Button(Base):
    trigger = 'button'

    # --- controls: explicit local-console policy, journal and outcome still required
    def test_local_console_routine_absent_serial_valid(self):
        publish_capture(self.d)
        out = self.assertStatus(0, 'clean fixture without serial diagnostics')
        self.assertIn('SERIAL: JOURNAL-ONLY local-console', out)
        self.assertIn('outcome=PASS', out)

    def test_clean_fixture_with_serial_lines_exits_0(self):
        add_serial_diagnostics(self.d, self.trigger)
        publish_capture(self.d)
        out = self.assertStatus(0, 'serial diagnostics present')
        self.assertIn('SERIAL: JOURNAL-ONLY local-console', out)

    # --- missing journal record
    def test_missing_event_record(self):
        drop_lines(self.d / 'boot1/journal.current', 'ACPI POWER BUTTON event=fixed')
        renumber(self.d / 'boot1/journal.current')
        sync_previous(self.d)
        publish_capture(self.d)
        self.fails('journal lacks the kernel event record', 'JOURNAL')

    def test_missing_event_journal_but_serial_present(self):
        # Serial lines must not substitute for the journal record.
        add_serial_diagnostics(self.d, self.trigger)
        drop_lines(self.d / 'boot1/journal.current', 'ACPI POWER BUTTON event=fixed')
        sync_previous(self.d)
        publish_capture(self.d)
        self.fails('journal record missing although serial has it', 'JOURNAL')

    def test_duplicate_event_record(self):
        p = self.d / 'boot1/journal.current'
        lines = p.read_text().splitlines(keepends=True)
        i = next(n for n, l in enumerate(lines) if 'ACPI POWER BUTTON event=fixed' in l)
        lines.insert(i + 1, lines[i])
        p.write_text(''.join(lines))
        renumber(p)
        sync_previous(self.d)
        publish_capture(self.d)
        self.fails('two button events', 'JOURNAL')

    def test_event_record_from_other_boot(self):
        other = secrets.token_hex(16)
        p = self.d / 'boot1/journal.current'
        lines = p.read_text().splitlines(keepends=True)
        lines = [l.replace(l.split()[1], other) if 'ACPI POWER BUTTON event=fixed' in l else l for l in lines]
        p.write_text(''.join(lines))
        sync_previous(self.d)
        publish_capture(self.d)
        self.fails('event record bound to a foreign boot id', 'JOURNAL')

    def test_extra_record_from_other_boot(self):
        # One genuine event plus one replayed from another boot: count of
        # boot1-bound records stays 1, only occurrence binding refuses it.
        other = secrets.token_hex(16)
        p = self.d / 'boot1/journal.current'
        lines = p.read_text().splitlines(keepends=True)
        i = next(n for n, l in enumerate(lines) if 'ACPI POWER BUTTON event=fixed' in l)
        lines.append(lines[i].replace(lines[i].split()[1], other).replace(f' {lines[i].split()[2]} ', f' {len(lines) + 1} ', 1))
        p.write_text(''.join(lines))
        sync_previous(self.d)
        publish_capture(self.d)
        self.fails('foreign-boot replayed event alongside the genuine one', 'JOURNAL')

    def test_boot1_not_fresh_disk(self):
        (self.d / 'boot1/journal.previous').write_text((self.d / 'boot1/journal.current').read_text().replace(' 1 ', ' 1 ', 1))
        publish_capture(self.d)
        self.fails('boot1 disk already had a previous journal', 'JOURNAL')

    def test_missing_ssh_complete_record(self):
        edit_journal(self.d / 'boot1/journal.current', 'SSH SHUTDOWN COMPLETE', 'SSH SHUTDOWN COMPLETX')
        sync_previous(self.d)
        publish_capture(self.d)
        self.fails('no SSH SHUTDOWN COMPLETE in journal', 'JOURNAL')

    def test_sshd_log_disagrees(self):
        drop_lines(self.d / 'boot1/sshd.log', 'SSH POWER BUTTON')
        sync_previous(self.d)
        publish_capture(self.d)
        self.fails('/var/log/sshd lacks the button line', 'JOURNAL')

    def test_event_before_readiness(self):
        p = self.d / 'boot1/journal.current'
        lines = p.read_text().splitlines(keepends=True)
        ev = next(l for l in lines if 'ACPI POWER BUTTON event=fixed' in l)
        lines.remove(ev)
        lines.insert(2, ev)
        # renumber to keep sequence contiguous
        out = []
        for n, l in enumerate(lines, 1):
            f = l.split(' ', 3)
            out.append(' '.join([f[0], f[1], str(n), f[3]]))
        p.write_text(''.join(out))
        sync_previous(self.d)
        publish_capture(self.d)
        self.fails('event before SSH LISTENING', 'JOURNAL')

    # --- journal record without durable outcome
    def test_no_restart_performed(self):
        shutil.rmtree(self.d / 'boot2')
        (self.d / 'boot2.serial').unlink()
        set_run(self.d, boot2_qemu=None, canary_read_boot2=None, host_key_boot2=None)
        self.assertIn('INDETERMINATE', self.assertStatus(2, 'restart capture incomplete'))

    def test_canary_lost_on_restart(self):
        (self.d / 'boot2/canary').unlink()
        set_run(self.d, canary_read_boot2='')
        publish_capture(self.d)
        self.fails('canary absent after restart', 'DURABLE')

    def test_canary_never_reached_disk(self):
        (self.d / 'boot1/canary').unlink()
        publish_capture(self.d)
        self.fails('canary absent from disk after boot1', 'DURABLE')

    def test_canary_wrong_bytes(self):
        (self.d / 'boot2/canary').write_text('0' * 32 + '\n')
        publish_capture(self.d)
        self.fails('canary changed', 'DURABLE')

    def test_journal_not_preserved(self):
        p = self.d / 'boot2/journal.previous'
        lines = p.read_text().splitlines(keepends=True)
        p.write_text(''.join(lines[:-3]))
        publish_capture(self.d)
        self.fails('previous journal truncated', 'DURABLE')

    # --- dirty restart
    def test_dirty_restart_failed(self):
        for f in ('boot2.serial', 'boot2/journal.current'):
            edit_journal(self.d / f, 'streak=0 previous=ended', 'streak=1 previous=failed')
            edit_journal(self.d / f, 'fence=none previous=ended assessed=ended', 'fence=none previous=failed assessed=failed')
        publish_capture(self.d)
        self.fails('restart reports previous=failed', 'DURABLE')

    def test_dirty_restart_not_ready_streak0(self):
        for f in ('boot2.serial', 'boot2/journal.current'):
            edit_journal(self.d / f, 'streak=0 previous=ended', 'streak=0 previous=not_ready')
        publish_capture(self.d)
        self.fails('restart reports previous=not_ready (fence line untouched)', 'DURABLE')

    def test_dirty_restart_serial_only(self):
        edit(self.d / 'boot2.serial', 'streak=0 previous=ended', 'streak=1 previous=failed')
        publish_capture(self.d)
        self.fails('serial and journal disagree on restart cleanliness', 'DURABLE')

    def test_restart_refused(self):
        edit(self.d / 'boot2.serial', 'FSD READY', 'RECOVERY WRITABLE REFUSED reason=storage_fence previous=failed fence=none\nFSD READX')
        publish_capture(self.d)
        self.fails('restart refused writable entry', 'DURABLE')

    def test_restart_end_unclean(self):
        # The restart came up clean and served, but did not itself end in order.
        edit(self.d / 'boot2.serial', 'SERVED SHUTDOWN FINALIZED status=0', 'SERVED SHUTDOWN FINALIZEX')
        publish_capture(self.d)
        self.fails('restart did not finalize', 'DURABLE')

    def test_restart_panic(self):
        edit(self.d / 'boot2.serial', 'ABSD BOOT OK', 'ABSD PANIC emergency path\nABSD BOOT OK')
        publish_capture(self.d)
        self.fails('panic during restart', 'DURABLE')

    def test_restart_host_key_regenerated(self):
        edit_journal(self.d / 'boot2/journal.current', 'FSD HOST KEY PRESENT', 'FSD HOST KEY GENERATED')
        publish_capture(self.d)
        self.fails('seed did not persist', 'DURABLE')

    # --- boot1 end
    def test_qemu_zero_without_end_lines(self):
        edit(self.d / 'boot1.serial', 'SERVED SHUTDOWN FINALIZED status=0', 'X')
        publish_capture(self.d)
        self.fails('exit 0 but finalizer line missing (triple-fault shape)', 'END')

    def test_boot1_unclean_fallback_on_serial(self):
        edit(self.d / 'boot1.serial', 'USER EXIT pid=2', 'ACPI POWER BUTTON outcome=unclean reason=lifecycle-timeout fallback=stop\nUSER EXIT pid=2')
        publish_capture(self.d)
        self.fails('unclean fallback on serial', 'END')

    def test_unclean_in_journal(self):
        edit(self.d / 'boot1/journal.current', 'USER EXIT pid=3 status=0', 'USER EXIT pid=3 status=0 accepted=false')
        sync_previous(self.d)
        publish_capture(self.d)
        self.fails('accepted=false in journal', 'JOURNAL')


class Ssh(Base):
    trigger = 'ssh'

    def test_local_console_routine_absent_serial_valid(self):
        publish_capture(self.d)
        out = self.assertStatus(0, 'clean ssh fixture')
        self.assertIn('SERIAL: JOURNAL-ONLY local-console', out)

    def test_clean_with_serial_exits_0(self):
        add_serial_diagnostics(self.d, self.trigger)
        publish_capture(self.d)
        self.assertStatus(0, 'serial present')

    def test_missing_requested_record(self):
        edit_journal(self.d / 'boot1/journal.current', 'SSH SHUTDOWN REQUESTED', 'SSH SHUTDOWN REQUESTEX')
        sync_previous(self.d)
        publish_capture(self.d)
        self.fails('no SSH SHUTDOWN REQUESTED in journal', 'JOURNAL')

    def test_missing_machine_request(self):
        drop_lines(self.d / 'boot1/journal.current', 'machine request')
        sync_previous(self.d)
        publish_capture(self.d)
        self.fails('no machine request record', 'JOURNAL')

    def test_button_event_in_ssh_case(self):
        p = self.d / 'boot1/journal.current'
        lines = p.read_text().splitlines(keepends=True)
        i = next(n for n, l in enumerate(lines) if 'machine request' in l)
        f = lines[i].split(' ', 3)
        lines.insert(i, f'J1 {f[1]} 0 1 6 kernel 1 8 ACPI POWER BUTTON event=fixed request=halt\n')
        out = []
        for n, l in enumerate(lines, 1):
            g = l.split(' ', 3)
            out.append(' '.join([g[0], g[1], str(n), g[3]]))
        p.write_text(''.join(out))
        sync_previous(self.d)
        publish_capture(self.d)
        self.fails('trigger confusion: button event in an SSH case', 'JOURNAL')

    def test_shutdown_refused_reply(self):
        set_run(self.d, trigger_reply={'status': 1, 'stdout': 'halt: a halt is already under way\n'})
        sync_previous(self.d)
        publish_capture(self.d)
        self.fails('ssh shutdown reply was a refusal', 'JOURNAL')

    def test_canary_lost(self):
        (self.d / 'boot2/canary').unlink()
        publish_capture(self.d)
        self.fails('canary absent after restart', 'DURABLE')

    def test_dirty_restart(self):
        for f in ('boot2.serial', 'boot2/journal.current'):
            edit_journal(self.d / f, 'streak=0 previous=ended', 'streak=1 previous=failed')
        publish_capture(self.d)
        self.fails('dirty restart', 'DURABLE')



class Delivery(Base):
    trigger = 'button'

    def test_headless_missing_serial_fails(self):
        set_run(self.d, profile='headless')
        publish_capture(self.d)
        out = self.assertStatus(1, 'headless requires serial')
        self.assertIn('SERIAL FAIL', out)
        self.assertIn('OUTCOME: PASS', out)

    def test_headless_serial_present_passes(self):
        set_run(self.d, profile='headless')
        add_serial_diagnostics(self.d, self.trigger)
        publish_capture(self.d)
        self.assertStatus(0, 'headless complete')

    def test_unknown_profile_unusable(self):
        set_run(self.d, profile='typo')
        publish_capture(self.d)
        self.assertStatus(2, 'unknown profile')

    def test_timeout_missing_cause_fails(self):
        set_run(self.d, shutdown_outcome='unclean-timeout')
        publish_capture(self.d)
        out = self.assertStatus(1, 'missing emergency cause')
        self.assertIn('EMERGENCY FAIL', out)
        self.assertIn('OUTCOME: FAIL', out)

    def test_timeout_present_cannot_pass_clean_oracle(self):
        set_run(self.d, shutdown_outcome='unclean-timeout')
        with (self.d / 'boot1.serial').open('a') as f:
            f.write('ACPI POWER BUTTON outcome=unclean reason=lifecycle-timeout fallback=stop\n')
        publish_capture(self.d)
        out = self.assertStatus(1, 'unclean never clean')
        self.assertIn('EMERGENCY: PASS', out)
        self.assertIn('OUTCOME: FAIL', out)

    def test_wrong_timeout_cause_fails(self):
        set_run(self.d, shutdown_outcome='unclean-timeout')
        with (self.d / 'boot1.serial').open('a') as f:
            f.write('ACPI POWER BUTTON outcome=unclean reason=other fallback=stop\n')
        publish_capture(self.d)
        self.assertIn('EMERGENCY FAIL', self.assertStatus(1, 'wrong cause'))

    def test_duplicate_timeout_cause_fails(self):
        set_run(self.d, shutdown_outcome='unclean-timeout')
        with (self.d / 'boot1.serial').open('a') as f:
            f.write('ACPI POWER BUTTON outcome=unclean reason=lifecycle-timeout fallback=stop\n' * 2)
        publish_capture(self.d)
        self.assertIn('EMERGENCY FAIL', self.assertStatus(1, 'duplicate cause'))

    def test_worker_framed_cause_is_not_raw_emergency(self):
        set_run(self.d, shutdown_outcome='unclean-timeout')
        with (self.d / 'boot1.serial').open('a') as f:
            f.write(chunks('ACPI POWER BUTTON outcome=unclean reason=lifecycle-timeout fallback=stop\n'))
        publish_capture(self.d)
        self.assertIn('EMERGENCY FAIL', self.assertStatus(1, 'worker output is not emergency'))

    def test_missing_profile_unusable(self):
        p = self.d / 'run.json'
        run = json.loads(p.read_text())
        del run['profile']
        p.write_text(json.dumps(run))
        publish_capture(self.d)
        self.assertStatus(2, 'missing explicit profile')

    def test_unknown_outcome_unusable(self):
        set_run(self.d, shutdown_outcome='typo')
        publish_capture(self.d)
        self.assertStatus(2, 'unknown outcome')

    def test_routine_journal_mutations(self):
        for trigger in ('button', 'ssh'):
            for token in ('SSH SHUTDOWN REQUESTED action=halt connections=0',
                          'SSH SHUTDOWN COMPLETE action=halt connections=0 children_started=3 tcp_closing=0'):
                for mutation in ('missing', 'wrong', 'duplicate'):
                    with self.subTest(trigger=trigger, token=token, mutation=mutation):
                        with tempfile.TemporaryDirectory() as root:
                            d = make_case(root, trigger)
                            # SSH requested fixture uses connections=1.
                            old = token.replace('connections=0', 'connections=1') if trigger == 'ssh' else token
                            new = '' if mutation == 'missing' else old.replace('action=halt', 'action=reboot') if mutation == 'wrong' else old + '\n' + old
                            edit_journal(d / 'boot1/journal.current', old, new)
                            sync_previous(d)
                            publish_capture(d)
                            status, out = run_judge(d)
                            self.assertEqual(status, 1, out)
                            self.assertIn('JOURNAL FAIL', out)

class SshDelivery(Delivery):
    trigger = 'ssh'


class Capture(Base):
    """Start with completed fixture; never republish after capture corruption."""
    def indeterminate(self):
        out = self.assertStatus(2, 'incomplete acquisition')
        self.assertIn('INDETERMINATE', out)
        self.assertNotIn('OUTCOME: PASS', out)
        self.assertNotIn('OUTCOME: FAIL', out)

    def test_missing_manifests(self):
        for boot in ('boot1', 'boot2'):
            with self.subTest(boot=boot):
                p = self.d / f'{boot}.extract.tsv'
                raw = p.read_bytes()
                p.unlink()
                self.indeterminate()
                p.write_bytes(raw)

    def test_bad_manifest_rows(self):
        p = self.d / 'boot1.extract.tsv'
        raw = p.read_text()
        rows = raw.splitlines(keepends=True)
        changes = [raw[:-1], ''.join(rows[:-1]), raw + rows[0],
                   raw.replace('/var/log/journal/current\t', '/wrong/path\t'),
                   raw.replace('journal.current\t', 'foreign\t'),
                   raw.replace('\t0\n', '\t-1\n', 1)]
        for changed in changes:
            with self.subTest(changed=changed):
                p.write_text(changed)
                self.indeterminate()
        p.write_text(raw)

    def test_missing_declared_file(self):
        (self.d / 'boot1/journal.current').unlink()
        self.indeterminate()

    def test_partial_declared_file(self):
        p = self.d / 'boot1/journal.current'
        p.write_bytes(p.read_bytes()[:-1])
        self.indeterminate()

    def test_absent_file_unexpectedly_present(self):
        (self.d / 'boot1/fsd.log').write_bytes(b'unexpected')
        self.indeterminate()

    def test_missing_serial_capture(self):
        (self.d / 'boot2.serial').unlink()
        self.indeterminate()

    def test_missing_terminal_metadata(self):
        p = self.d / 'run.json'
        r = json.loads(p.read_bytes())
        del r['boot2_qemu']
        p.write_text(json.dumps(r))
        self.indeterminate()

    def test_complete_true_missing_product_record_fails(self):
        drop_lines(self.d / 'boot1/journal.current', 'ACPI POWER BUTTON event=fixed')
        renumber(self.d / 'boot1/journal.current')
        sync_previous(self.d)
        publish_capture(self.d)
        self.fails('completed observation lacks product record', 'JOURNAL')

    def test_reads_once_after_preconditions(self):
        import importlib.util
        from collections import Counter
        spec = importlib.util.spec_from_file_location('judge_under_test', JUDGE)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        original = module.read
        seen = Counter()
        def counted(path):
            seen[str(path)] += 1
            blob = original(path)
            if path.name == 'journal.current':
                path.write_bytes(b'changed after snapshot')
            return blob
        module.read = counted
        self.assertEqual(module.judge(self.d)[0], 0)
        self.assertTrue(seen)
        self.assertEqual(set(seen.values()), {1})
        self.assertEqual(len(seen), 19)  # run, two TSVs, two serials, 14 files
        seen.clear()
        (self.d / 'boot2.extract.tsv').unlink()
        with self.assertRaises(ValueError):
            module.judge(self.d)
        self.assertFalse(any('/boot1/' in p or '/boot2/' in p or p.endswith('.serial') for p in seen))

    def test_complete_capture_recorded_timeout_is_product_failure(self):
        set_run(self.d, boot1_qemu='timeout')
        publish_capture(self.d)
        self.fails('completed extraction after recorded boot timeout', 'END')

    def test_failed_or_interrupted_extraction_has_no_manifest(self):
        (self.d / 'boot1.extract.tsv').unlink()
        (self.d / 'boot2.extract.tsv').unlink()
        self.indeterminate()

    def test_truthful_absent_optional_segment_can_pass(self):
        (self.d / 'boot1/journal.current.0').unlink()
        publish_capture(self.d)
        self.assertStatus(0, 'completed capture observed optional segment absent')

    def test_completed_empty_serial_is_product_failure(self):
        (self.d / 'boot1.serial').write_bytes(b'')
        publish_capture(self.d)
        self.fails('captured empty serial is not missing collection', 'END')

    def test_serial_loss_required_capture_indeterminate(self):
        for profile in ('local-console', 'headless'):
            for boot_name in ('boot1', 'boot2'):
                for lost in (0, 1):
                    with self.subTest(profile=profile, boot=boot_name, lost=lost):
                        with tempfile.TemporaryDirectory() as root:
                            d = make_case(root, 'button')
                            set_run(d, profile=profile)
                            if profile == 'headless':
                                add_serial_diagnostics(d, 'button')
                            p = d / boot_name / 'journal.current'
                            rows = p.read_text().splitlines()
                            boot = rows[0].split()[1]
                            rows.append(f'J1 {boot} {len(rows)+1} 1 4 serial-tx 1 8 serial transmit loss bytes={lost}')
                            p.write_text('\n'.join(rows) + '\n')
                            if boot_name == 'boot1':
                                sync_previous(d)
                            publish_capture(d)
                            status, out = run_judge(d)
                            self.assertEqual(status, 2 if lost else 0, out)
                            if lost:
                                self.assertIn('INDETERMINATE', out)


class RealEvidence(unittest.TestCase):
    """Same hostile mutations applied to copies of the real native cases."""

    def setUp(self):
        real = os.environ.get('REAL202')
        if not real:
            self.skipTest('REAL202 not set (host-only run before native evidence)')
        self.real = pathlib.Path(real)
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        if hasattr(self, 'tmp'):
            self.tmp.cleanup()

    def copy(self, trigger):
        d = pathlib.Path(tempfile.mkdtemp(dir=self.tmp.name)) / trigger
        shutil.copytree(self.real / trigger, d)
        set_run(d, profile='local-console')
        return d

    def check(self, d, want):
        status, out = run_judge(d)
        self.assertEqual(status, want, out)
        return out

    def test_real_cases_judged(self):
        # Original completion records copied unchanged; only the new profile
        # declaration is added to run.json in our disposable copy.
        for t in ('button', 'ssh'):
            d = self.copy(t)
            self.check(d, 0)

    def test_real_missing_journal_record(self):
        for t, needle in (('button', 'ACPI POWER BUTTON event=fixed'), ('ssh', 'machine request')):
            d = self.copy(t)
            drop_lines(d / 'boot1/journal.current', needle)
            renumber(d / 'boot1/journal.current')
            sync_previous(d)
            publish_capture(d)
            out = self.check(d, 1)
            self.assertIn('JOURNAL FAIL', out)
            self.assertIn('DURABLE: PASS', out)   # isolated: only the journal record is missing

    def test_real_record_without_durable_outcome(self):
        for t in ('button', 'ssh'):
            d = self.copy(t)
            (d / 'boot2/canary').unlink()
            publish_capture(d)
            out = self.check(d, 1)
            self.assertIn('JOURNAL: PASS', out)    # journal record intact, outcome not
            self.assertIn('DURABLE FAIL', out)
            d = self.copy(t)
            shutil.rmtree(d / 'boot2')
            (d / 'boot2.serial').unlink()
            out = self.check(d, 2)
            self.assertIn('INDETERMINATE', out)

    def test_real_dirty_restart(self):
        for t in ('button', 'ssh'):
            d = self.copy(t)
            for f in ('boot2.serial', 'boot2/journal.current'):
                edit_journal(d / f, 'streak=0 previous=ended', 'streak=1 previous=failed')
            publish_capture(d)
            out = self.check(d, 1)
            self.assertIn('JOURNAL: PASS', out)
            self.assertIn("previous=failed (need ended: dirty restart)", out)


if __name__ == '__main__':
    unittest.main(verbosity=2)
