#!/usr/bin/env python3
"""#202 journal-plus-outcome oracle: judge one case directory.

Usage: python3 -I judge202.py CASE_DIR

CASE_DIR layout (written by case202.py on a test host; fixtures by test_judge202.py):
  run.json              trigger ("button"|"ssh"), nonce, qemu statuses,
                        host keys, SSH canary reads, trigger reply
  boot1.serial          raw COM1 file of the triggered boot
  boot2.serial          raw COM1 file of the restart (same disk image)
  boot1/<name>          files read from the disk by the host reader after
  boot2/<name>          boot1 / boot2 exited (names in FILES below); a file
                        that did not exist on disk is simply absent

Five judgments are kept separate (non-collapsible):
  JOURNAL   boot1's persisted journal records the trigger chain exactly once,
            bound to boot1's boot id, cross-checked against /var/log/sshd.
  END       boot1's own end lines that reach serial (they do today) and QEMU 0.
  DURABLE   the restart of the same disk: the canary written before the
            trigger reads back (SSH and host reader), boot1's journal survives
            byte for byte as the rotated previous set, the restart is clean
            (FSD RECOVERY ... streak=0 previous=ended, fence none) in both the
            serial and the journal, no recovery/distress, host key persisted,
            and the restart itself ends in order.
  SERIAL    routine diagnostics are required on headless serial; local-console
            uses the journal chain above. Profile is explicit in run.json.
  EMERGENCY declared unclean-timeout requires exactly one raw serial cause.
            It always fails the clean OUTCOME, even with complete clean fixtures.

run.json requires profile="local-console"|"headless". Optional shutdown_outcome
is "clean" (default) or "unclean-timeout". This is a clean oracle, not a timeout
acceptance gate. Timeout cause visibility is reported separately from clean state.
Exit: 0 = clean OUTCOME and profile delivery PASS; 1 = any failed judgment;
2 = INDETERMINATE capture/required-serial loss, or unusable input. Both existing
bootN.extract.tsv inventories are required; run only after collector exit on a
frozen directory. See shutdown-judge202.md. Historical exit 10 and verdicts
belong to the frozen judge.
"""
import json
import pathlib
import re
import sys

FILES = {
    'journal.previous.0': '/var/log/journal/previous.0',
    'journal.previous': '/var/log/journal/previous',
    'journal.current.0': '/var/log/journal/current.0',
    'journal.current': '/var/log/journal/current',
    'sshd.log': '/var/log/sshd',
    'fsd.log': '/var/log/fsd',
    'canary': '/home/operator/canary-202',
}

# Every string verified against K e840ac7 / P 1ee8afef source (DISTRESS-SOURCES
# in NATIVE-PLAN.md). Applies to raw serial, decoded worker chunks and the
# reconstructed journal lines of both boots.
DISTRESS = ['ABSD PANIC', 'KERNEL FAULT vector=', 'outcome=unclean', 'REFUSED',
            'accepted=false', 'FINALIZE FAILED', 'RECOVERY RESET',
            'S5 POWEROFF FAILED', 'RECOVERY END FACT FAILED',
            'SERVED SERVICE FAULT', 'RECOVERY WRITABLE RESUMED',
            'SERVED SHUTDOWN STREAM FAILED', 'init: FAILED']

EVENT = 'ACPI POWER BUTTON event=fixed request=halt'
OFFER = 'fixed-power-button halt'          # acpi.button kernel_log record
BUTTON = 'SSH POWER BUTTON request=halt accepted=true'
MACHINE = re.compile(r'conn \d+: machine request "halt"$')
REQUESTED = re.compile(r'^SSH SHUTDOWN REQUESTED action=halt connections=\d+$')
COMPLETE = re.compile(r'^SSH SHUTDOWN COMPLETE action=halt connections=\d+ children_started=\d+ tcp_closing=0$')
LISTENING = re.compile(r'^SSH LISTENING port=22 ')
RECOVERY = re.compile(r'^FSD RECOVERY seq=(\d+) streak=(\d+) previous=(\w+)$')
FENCE = re.compile(r'^FSD STORAGE FENCE fence=(\w+) previous=(\w+) assessed=(\w+)$')

J1 = re.compile(r'^J1 ([0-9a-f]{32}) (\d+) (\d+) (\d+) (\S+) (\S+) (\d+) ?(.*)$')
CHUNK = re.compile(rb'EXTERNAL OUTPUT CHUNK offset=[0-9a-f]+ data=([0-9a-f]*)\r?$')


def unescape(text):
    return re.sub(r'\\x([0-9a-fA-F]{2})', lambda m: chr(int(m.group(1), 16)), text)


def records(blob):
    """Complete J1 records (bytes -> list of dicts). Malformed lines are
    returned separately so a judge never silently skips them."""
    out, bad = [], []
    for raw in blob.decode('utf-8', 'replace').split('\n'):
        if not raw:
            continue
        m = J1.match(raw)
        if not m:
            bad.append(raw)
            continue
        out.append({'boot': m.group(1), 'seq': int(m.group(2)), 'source': m.group(5),
                    'message': m.group(8)})
    return out, bad


def journal_lines(recs):
    """(seq, source, line) in journal order. Kernel and other typed sources
    are one line per record; service.* records carry 'pid=N stream=S payload'
    fragments that are concatenated per (source, pid, stream) and split on
    newline (records split lines at arbitrary byte boundaries)."""
    lines, partial = [], {}
    for r in recs:
        if r['source'].startswith('service.'):
            m = re.match(r'pid=(\d+) stream=(\w+) (.*)$', r['message'])
            if not m:
                lines.append((r['seq'], r['source'], unescape(r['message'])))
                continue
            key = (r['source'], m.group(1), m.group(2))
            if m.group(2) == 'lifecycle':
                lines.append((r['seq'], r['source'], unescape(m.group(3))))
                continue
            buf = partial.get(key, '') + unescape(m.group(3))
            *done, rest = buf.split('\n')
            for line in done:
                lines.append((r['seq'], r['source'], line))
            partial[key] = rest
        else:
            lines.append((r['seq'], r['source'], unescape(r['message'])))
    for (source, _, _), rest in partial.items():
        if rest:
            lines.append((10**12, source, rest))
    return lines


def serial_lines(raw):
    """Raw kernel/init lines plus decoded worker lines, in arrival order."""
    lines, wbuf = [], b''
    for ln in raw.split(b'\n'):
        m = CHUNK.match(ln)
        if m:
            wbuf += bytes.fromhex(m.group(1).decode())
            while b'\n' in wbuf:
                one, wbuf = wbuf.split(b'\n', 1)
                lines.append(one.decode('utf-8', 'replace'))
        else:
            lines.append(ln.rstrip(b'\r').decode('utf-8', 'replace'))
    if wbuf:
        lines.append(wbuf.decode('utf-8', 'replace'))
    return lines


def whole_console(raw):
    """Plan PYCONSOLE: raw serial plus every decoded chunk, no cutoff."""
    chunks = re.findall(rb'EXTERNAL OUTPUT CHUNK offset=[0-9a-f]+ data=([0-9a-f]*)\r?\n', raw)
    return raw + b'\n' + b''.join(bytes.fromhex(c.decode()) for c in chunks)


class Judgment:
    def __init__(self, name):
        self.name, self.fails, self.notes = name, [], []

    def need(self, ok, text):
        if not ok:
            self.fails.append(text)
        return ok

    def note(self, text):
        self.notes.append(text)

    @property
    def verdict(self):
        return 'PASS' if not self.fails else 'FAIL'


def read(path):
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None


class CaptureError(ValueError):
    """Collection precondition is unestablished, not a product verdict."""


def capture(case):
    """Consume a frozen case202 directory, checking producer records first.

    Metadata is read once before payload acquisition. TSVs are published after
    extraction. Collector exit and a frozen directory are caller preconditions;
    these inventories are neither atomic seals nor content authentication.
    """
    try:
        run_raw = read(case / 'run.json')
        if run_raw is None:
            raise CaptureError('run.json missing')
        run = json.loads(run_raw)
        terminal = {k: run[k] for k in ('boot1_qemu', 'boot2_qemu')}
        if any(type(v) is not int and v != 'timeout' for v in terminal.values()):
            raise CaptureError('boot terminal status missing/invalid')
        manifests = {}
        for boot in ('boot1', 'boot2'):
            raw = read(case / f'{boot}.extract.tsv')
            if raw is None or not raw.endswith(b'\n'):
                raise CaptureError(f'{boot}: extraction inventory missing/partial')
            rows = raw.decode('utf-8').splitlines()
            observed = {}
            for row in rows:
                fields = row.split('\t')
                if len(fields) != 3:
                    raise CaptureError(f'{boot}: invalid inventory row')
                name, path, size = fields
                if name in observed or name not in FILES or FILES[name] != path:
                    raise CaptureError(f'{boot}: inventory name/path mismatch')
                if size != 'ABSENT' and re.fullmatch(r'0|[1-9][0-9]*', size) is None:
                    raise CaptureError(f'{boot}: invalid inventory byte count')
                observed[name] = None if size == 'ABSENT' else int(size)
            if set(observed) != set(FILES):
                raise CaptureError(f'{boot}: incomplete extraction inventory')
            manifests[boot] = observed
        # No payload reads occur until every producer prerequisite above passes.
        serial, files = {}, {}
        for boot in ('boot1', 'boot2'):
            serial[boot] = read(case / f'{boot}.serial')
            if serial[boot] is None:
                raise CaptureError(f'{boot}: serial capture missing')
            files[boot] = {name: read(case / boot / name) for name in FILES}
            for name, size in manifests[boot].items():
                blob = files[boot][name]
                if (size is None and blob is not None) or (size is not None and (blob is None or len(blob) != size)):
                    raise CaptureError(f'{boot}/{name}: snapshot differs from completed acquisition')
            # END and DURABLE require serial on both profiles. Known UART loss
            # can leave that obligation unobservable even with S5 exit status 0.
            journal = (files[boot]['journal.current.0'] or b'') + (files[boot]['journal.current'] or b'')
            recs, _ = records(journal)
            for _, source, line in journal_lines(recs):
                loss = re.fullmatch(r'serial transmit loss bytes=([0-9]+)', line)
                if source == 'serial-tx' and loss and int(loss.group(1)) > 0:
                    raise CaptureError(f'{boot}: recorded serial-tx loss makes required serial evidence uncertain')
        return run, serial['boot1'], serial['boot2'], files['boot1'], files['boot2']
    except CaptureError:
        raise
    except (OSError, UnicodeError, ValueError, KeyError, TypeError, SyntaxError) as e:
        raise CaptureError(f'invalid/incomplete acquisition metadata: {e}') from e


def distress(j, label, blob):
    for s in DISTRESS:
        j.need(s.encode() not in blob, f'{label}: distress/refusal marker {s!r}')


def end_lines(j, label, lines, boot, qemu):
    """Orderly end lines that reach serial after init releases presentation."""
    want = [
        ('served-shutdown', re.compile(r'^SERVED SHUTDOWN action=halt worker_status=0 file_server_status=0 orphans_reaped=0 drained=true$')),
        ('journal-drain', re.compile(r'^JOURNAL DRAIN disposition=flushed journal boot=' + re.escape(boot or 'x') + r' .* error=None$')),
        ('fsd-final', re.compile(r'^FSD FINALIZED boot=' + re.escape(boot or 'x') + r'$')),
        ('served-final', re.compile(r'^SERVED SHUTDOWN FINALIZED status=0$')),
        ('boot-ok', re.compile(r'^ABSD BOOT OK$')),
        ('s5', re.compile(r'^ACPI S5 POWEROFF pm1a=')),
    ]
    prev = -1
    for name, pat in want:
        idx = [i for i, l in enumerate(lines) if pat.search(l)]
        if j.need(len(idx) == 1, f'{label}: {name} count={len(idx)} (need 1)'):
            j.need(idx[0] > prev, f'{label}: {name} out of order')
            prev = idx[0]
    j.need(qemu == 0, f'{label}: qemu status {qemu!r} (need 0; never sufficient alone)')


def judge(case):
    case = pathlib.Path(case)
    run, s1, s2, f1, f2 = capture(case)
    trigger = run['trigger']
    if trigger not in ('button', 'ssh'):
        raise ValueError(f'unknown trigger {trigger!r}')
    profile = run['profile']
    if profile not in ('local-console', 'headless'):
        raise ValueError(f'unknown profile {profile!r}')
    shutdown_outcome = run.get('shutdown_outcome', 'clean')
    if shutdown_outcome not in ('clean', 'unclean-timeout'):
        raise ValueError(f'unknown shutdown_outcome {shutdown_outcome!r}')
    l1, l2 = serial_lines(s1), serial_lines(s2)

    # Occurrence binding: boot1's id comes from boot1's own serial finalizer,
    # not from the journal being judged.
    m = [re.match(r'^FSD FINALIZED boot=([0-9a-f]{32})$', l) for l in l1]
    b1 = [x.group(1) for x in m if x]
    boot1 = b1[0] if len(b1) == 1 else None
    m = [re.match(r'^FSD FINALIZED boot=([0-9a-f]{32})$', l) for l in l2]
    b2 = [x.group(1) for x in m if x]
    boot2 = b2[0] if len(b2) == 1 else None

    # ---------------- JOURNAL ----------------
    J = Judgment('JOURNAL')
    J.need(boot1 is not None, 'boot1 id: need exactly one FSD FINALIZED boot= on boot1 serial')
    cur1 = (f1['journal.current.0'] or b'') + (f1['journal.current'] or b'')
    recs1, bad1 = records(cur1)
    J.need(f1['journal.current'] is not None and recs1, 'boot1 journal current missing/empty on disk')
    J.need(not bad1, f'boot1 journal: {len(bad1)} malformed record lines')
    # FSD pre-creates all four journal files empty (ssh/src/fsd_server.rs
    # "FSD JOURNAL PREPARE"); a fresh fixture has an empty previous set.
    J.need(not f1['journal.previous'] and not f1['journal.previous.0'],
           'boot1 journal has a non-empty previous set: disk was not the fresh fixture')
    foreign = sorted({r['boot'] for r in recs1} - {boot1})
    J.need(not foreign, f'boot1 journal holds records of other boots {foreign}')
    seqs = [r['seq'] for r in recs1]
    J.need(seqs == list(range(1, len(seqs) + 1)), 'boot1 journal sequence not 1..n contiguous')
    jl = journal_lines([r for r in recs1 if r['boot'] == boot1])
    text1 = '\n'.join(l for _, _, l in jl).encode()
    distress(J, 'boot1 journal', text1)

    def at(pred, source=None):
        return [i for i, (_, s, l) in enumerate(jl) if (source is None or s == source) and pred(l)]

    listening = at(lambda l: bool(LISTENING.search(l)), 'service.sshd')
    J.need(len(listening) == 1, f'journal SSH LISTENING count={len(listening)} (need 1)')
    ev = at(lambda l: l == EVENT, 'kernel')
    offer = at(lambda l: l == OFFER, 'acpi.button')
    btn = at(lambda l: l == BUTTON, 'service.sshd')
    mach = at(lambda l: bool(MACHINE.search(l)), 'service.sshd')
    req = at(lambda l: bool(REQUESTED.match(l)), 'service.sshd')
    done = at(lambda l: bool(COMPLETE.match(l)), 'service.sshd')
    any_event = at(lambda l: 'ACPI POWER BUTTON event' in l)
    any_button = at(lambda l: 'SSH POWER BUTTON' in l)
    J.need(len(req) == 1, f'journal SSH SHUTDOWN REQUESTED count={len(req)} (need 1)')
    J.need(len(done) == 1, f'journal SSH SHUTDOWN COMPLETE count={len(done)} (need 1)')
    if trigger == 'button':
        J.need(len(ev) == 1 and len(any_event) == 1, f'journal button event count={len(any_event)} exact={len(ev)} (need 1)')
        J.need(len(offer) == 1, f'journal acpi.button offer count={len(offer)} (need 1)')
        J.need(len(btn) == 1 and len(any_button) == 1, f'journal SSH POWER BUTTON count={len(any_button)} exact={len(btn)} (need 1)')
        J.need(not mach, f'journal has {len(mach)} SSH machine request(s) in a button case')
        chain = [('listening', listening), ('event', ev), ('offer', offer), ('ssh-button', btn), ('requested', req), ('complete', done)]
    else:
        J.need(not any_event and not offer, 'journal has a power-button event in an SSH case')
        J.need(not any_button, 'journal has SSH POWER BUTTON in an SSH case')
        J.need(len(mach) == 1, f'journal SSH machine request "halt" count={len(mach)} (need 1)')
        chain = [('listening', listening), ('machine', mach), ('requested', req), ('complete', done)]
    prev = None
    for name, idx in chain:
        if len(idx) != 1:
            continue
        if prev is not None:
            J.need(idx[0] > prev[1], f'journal order: {name} before {prev[0]}')
        prev = (name, idx[0])
    # Independent sink: sshd's own /var/log/sshd on the same disk.
    sshd = (f1['sshd.log'] or b'').decode('utf-8', 'replace').splitlines()
    body = [re.sub(r'^\S+ sshd: ', '', l) for l in sshd]
    J.need(f1['sshd.log'] is not None, '/var/log/sshd missing after boot1')
    J.need(sum(1 for l in body if REQUESTED.match(l)) == 1, '/var/log/sshd SSH SHUTDOWN REQUESTED != 1')
    J.need(sum(1 for l in body if COMPLETE.match(l)) == 1, '/var/log/sshd SSH SHUTDOWN COMPLETE != 1')
    if trigger == 'button':
        J.need(sum(1 for l in body if l == BUTTON) == 1, '/var/log/sshd SSH POWER BUTTON != 1')
    else:
        J.need(sum(1 for l in body if MACHINE.search(l)) == 1, '/var/log/sshd machine request "halt" != 1')
        J.need(not any('SSH POWER BUTTON' in l for l in body), '/var/log/sshd has SSH POWER BUTTON in an SSH case')
    if trigger == 'ssh':
        reply = run.get('trigger_reply', {})
        J.need(reply.get('status') == 0 and 'ABSD is going down for halt' in reply.get('stdout', ''),
               f'SSH shutdown session reply not the accepted halt text/status 0: {reply!r}')
    else:
        J.need(run.get('trigger_reply', {}).get('qmp') == ['system_powerdown'],
               'button case must record exactly one QMP system_powerdown')

    # ---------------- END (boot1) ----------------
    E = Judgment('END')
    distress(E, 'boot1 serial', whole_console(s1))
    end_lines(E, 'boot1', l1, boot1, run.get('boot1_qemu'))
    E.need(sum(1 for l in l1 if l.startswith('ACPI POWER BUTTON ARMED mechanism=fixed delivery=bsp-poll')) == 1,
           'boot1: ACPI POWER BUTTON ARMED != 1')

    # ---------------- DURABLE (restart of the same disk) ----------------
    D = Judgment('DURABLE')
    nonce = run.get('nonce', '')
    D.need(re.fullmatch(r'[0-9a-f]{32}', nonce or '') is not None, 'nonce missing/malformed')
    want = (nonce + '\n').encode()
    D.need(run.get('canary_write', {}).get('status') == 0, 'canary write session did not exit 0')
    D.need(run.get('canary_read_boot1') == want.decode(), 'boot1 SSH canary read-back mismatch before trigger')
    D.need(f1['canary'] == want, 'canary not on disk (host reader) after boot1 shutdown')
    D.need(run.get('canary_read_boot2') == want.decode(), 'restart: SSH canary read mismatch')
    D.need(f2['canary'] == want, 'canary not on disk (host reader) after restart')
    D.need(boot2 is not None and boot2 != boot1, f'restart boot id {boot2!r} missing or equal to boot1')
    prev2 = (f2['journal.previous.0'] or b'') + (f2['journal.previous'] or b'')
    D.need(bool(cur1) and prev2 == cur1, 'boot1 journal did not survive byte-for-byte as the restart\'s previous set')
    cur2 = (f2['journal.current.0'] or b'') + (f2['journal.current'] or b'')
    recs2, bad2 = records(cur2)
    D.need(recs2 and not bad2, 'restart journal current missing/malformed')
    D.need({r['boot'] for r in recs2} == {boot2}, 'restart journal current not solely the restart boot')
    jl2 = journal_lines([r for r in recs2 if r['boot'] == boot2])
    text2 = '\n'.join(l for _, _, l in jl2).encode()
    distress(D, 'restart journal', text2)
    distress(D, 'restart serial', whole_console(s2))
    seq1 = [RECOVERY.match(l) for _, s, l in jl if s == 'service.fsd']
    seq1 = [m for m in seq1 if m]
    D.need(len(seq1) == 1 and seq1[0].group(2) == '0' and seq1[0].group(3) == 'none',
           'boot1 journal: need one FSD RECOVERY ... streak=0 previous=none (fresh fixture)')
    first = int(seq1[0].group(1)) if len(seq1) == 1 else None
    for label, lines in (('restart journal', [l for _, s, l in jl2 if s == 'service.fsd']),
                         ('restart serial', l2)):
        rec = [m for m in (RECOVERY.match(l) for l in lines) if m]
        fen = [m for m in (FENCE.match(l) for l in lines) if m]
        if D.need(len(rec) == 1, f'{label}: FSD RECOVERY count={len(rec)} (need 1)'):
            D.need(rec[0].group(3) == 'ended', f'{label}: previous={rec[0].group(3)} (need ended: dirty restart)')
            D.need(rec[0].group(2) == '0', f'{label}: streak={rec[0].group(2)} (need 0)')
            D.need(first is not None and int(rec[0].group(1)) == first + 1,
                   f'{label}: ledger seq {rec[0].group(1)} is not boot1 seq+1')
        if D.need(len(fen) == 1, f'{label}: FSD STORAGE FENCE count={len(fen)} (need 1)'):
            D.need(fen[0].groups() == ('none', 'ended', 'ended'),
                   f'{label}: fence/previous/assessed={fen[0].groups()} (need none/ended/ended)')
        D.need(sum(1 for l in lines if l.startswith('FSD READY ')) == 1, f'{label}: FSD READY != 1')
    D.need(any(l == 'FSD HOST KEY PRESENT path=/ssh/host_ed25519_seed' for _, s, l in jl2),
           'restart journal: FSD HOST KEY PRESENT missing (seed not persisted)')
    D.need(run.get('host_key_boot1') and run.get('host_key_boot1') == run.get('host_key_boot2'),
           'restart served a different host key')
    D.need(any(LISTENING.search(l) for _, s, l in jl2 if s == 'service.sshd'), 'restart journal: SSH LISTENING missing')
    end_lines(D, 'restart', l2, boot2, run.get('boot2_qemu'))

    # ---------------- profile delivery and emergency visibility ----------------
    S = Judgment('SERIAL')
    emergency = Judgment('EMERGENCY')
    timeout = shutdown_outcome == 'unclean-timeout'
    cause = 'ACPI POWER BUTTON outcome=unclean reason=lifecycle-timeout fallback=stop'
    # Last-chance cause is a kernel raw UART line, not worker-framed output.
    causes = s1.decode('utf-8', 'replace').splitlines().count(cause)
    if timeout:
        emergency.need(causes == 1, f'boot1 raw serial emergency cause count={causes} (need 1)')
        E.need(False, 'declared unclean-timeout cannot satisfy the clean shutdown oracle')
    expect = [('kernel event', lambda l: l == EVENT), ('ssh button', lambda l: l == BUTTON)] if trigger == 'button' \
        else [('ssh machine request', lambda l: bool(MACHINE.search(l)))]
    expect += [('ssh requested', lambda l: bool(REQUESTED.match(l))),
               ('ssh complete', lambda l: bool(COMPLETE.match(l)))]
    present = {}
    for name, pred in expect:
        n = sum(1 for l in l1 if pred(l))
        present[name] = n
        if profile == 'headless':
            S.need(n == 1, f'boot1 serial {name}: count={n} (need 1)')
    S.note(present)

    outcome = all(j.verdict == 'PASS' for j in (J, E, D))
    report = {'case': case.name, 'profile': profile, 'shutdown_outcome': shutdown_outcome, 'trigger': trigger, 'boot1': boot1, 'boot2': boot2,
              'JOURNAL': J.verdict, 'END': E.verdict, 'DURABLE': D.verdict,
              'OUTCOME': 'PASS' if outcome else 'FAIL',
              'SERIAL': 'JOURNAL-ONLY local-console' if profile == 'local-console' else S.verdict,
              'EMERGENCY': emergency.verdict if timeout else 'NOT-REQUESTED',
              'serial_counts': present,
              'fails': {j.name: j.fails for j in (J, E, D, S, emergency) if j.fails}}
    status = 0 if outcome and S.verdict == 'PASS' and emergency.verdict == 'PASS' else 1
    return status, report


def main():
    try:
        status, report = judge(sys.argv[1])
    except CaptureError as e:
        print(f'INDETERMINATE CAPTURE: {e}')
        sys.exit(2)
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as e:
        print(f'UNUSABLE INPUT {type(e).__name__}: {e}')
        sys.exit(2)
    for k in ('case', 'profile', 'shutdown_outcome', 'trigger', 'boot1', 'boot2', 'JOURNAL', 'END', 'DURABLE', 'OUTCOME', 'SERIAL', 'EMERGENCY', 'serial_counts'):
        print(f'{k}: {report[k]}')
    for name, fails in report['fails'].items():
        for f in fails:
            print(f'  {name} FAIL: {f}')
    print(f"VERDICT outcome={report['OUTCOME']} serial={report['SERIAL']} exit={status}")
    sys.exit(status)


if __name__ == '__main__':
    main()
