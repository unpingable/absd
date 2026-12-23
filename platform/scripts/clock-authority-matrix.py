#!/usr/bin/env python3
"""An ordinary program cannot set the clock TLS validates against.

One served boot on a disposable kernel and VM. The operator's shell runs
/bin/clock-write-probe (src/bin/clock_write_probe.rs, installed here only),
which sends sshd's own `clock set` request through every handle value its
table can hold. The clock must not move. The operator's `clock set` then
moves it, so the boot shows the request works with the owner's handle, and
the probe is refused again.

A shell script the operator runs is read by the operator's shell and acts
as the operator (clock(1)): by path and as `sh FILE` its `clock set` sets
the clock, while the probe started from the same script is still refused.

sshd is the trusted holder: the kernel's Clock handle can be copied, so the
boundary is that sshd passes neither the handle nor a control channel on.
The probe runs as each kind of child sshd starts (direct exec, shell
command, pipeline stage, narrowed command, PTY command, sftp worker) and
reports its handles and control channels, on each new connection, after an
operator setting, and again under a new sshd on a second boot. A shell
started as a child (`nofs /bin/absd-sh -c ...`) has no session control
channel, so its `clock set` is refused; `absd-sh -c` without a prefix is
read by the session shell itself and is the operator's own line.
"""
import argparse
from pathlib import Path
import re
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import importlib.util
import ssh_absd

spec = importlib.util.spec_from_file_location('ssh_matrix', HERE / 'ssh-matrix.py')
sm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sm)

ASSERTED = 1_900_000_000
NESTED = 1_850_000_000
SCRIPTED = 1_950_000_000
REFUSED = re.compile(r'CLOCK WRITE REFUSED owner_handle=0 session_control=false service_control=false '
                     r'held_refused=[1-9]\d* absent_refused=[1-9]\d* '
                     r'not_refused=0 direct=Err\(-9\) generation=(\d+)->\1 source=(\d)->\2\r?\n')
# Every kind of process sshd starts for a session, each running the probe.
# The sftp subsystem's worker is /bin/absd-sftp, which this image replaces with the probe.
CHILDREN = (
    ('a direct exec request', 'clock-write-probe', ()),
    ('a session shell command', 'clock-write-probe; true', ()),
    ('a pipeline stage', 'clock-write-probe | cat', ()),
    ('a narrowed command', 'nofs clock-write-probe', ()),
    ('a PTY session command', 'clock-write-probe', ('-tt',)),
    ('the sftp subsystem worker', 'sftp', ('-s',)),
)


class Target(ssh_absd.AbsdTarget):
    def sshd_iso(self, regenerate=False):
        # Init gives sshd the clock-owner handle on a served boot only.
        return self.iso(0, self.root / 'sshd.elf', options='net fsd served', server=self.root / 'absd-fsd.elf')

    def files(self, authorized):
        probe = (self.root / 'target/x86_64-unknown-absd/release/clock_write_probe').read_bytes()
        return super().files(authorized) + [
            ('/bin/date', (self.root / 'commands/date').read_bytes()),
            ('/bin/clock-write-probe', probe),
            ('/bin/absd-sftp', probe),
        ]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--platform', required=True)
    p.add_argument('--kernel', required=True)
    p.add_argument('--work', required=True)
    p.add_argument('--qemu', required=True)
    args = p.parse_args()
    args.shell = str(Path(args.platform) / 'commands/absd-sh')
    args.boot_seconds = 900
    work = Path(args.work).resolve()
    work.mkdir(mode=0o700, parents=True, exist_ok=False)
    target = Target(args)
    key = sm.keygen(work / 'id_clock_operator')
    checks = 0

    def check(name, ok, detail=''):
        nonlocal checks
        print(('ok ' if ok else 'FAIL ') + name, flush=True)
        if not ok:
            raise RuntimeError(f'{name}: {detail}')
        checks += 1

    def run(command, extra=()):
        rc, out, err = client.run(key, command, extra=extra, timeout=180)
        return rc, out.decode(errors='replace'), err.decode(errors='replace')

    def status():
        rc, out, err = run('date --status')
        fields = dict(field.split('=', 1) for field in out.split() if '=' in field)
        check('date --status answers', rc == 0 and {'source', 'generation'} <= fields.keys(), (rc, out, err))
        return fields['source'], int(fields['generation'])

    def refused(how, command, extra=()):
        before = status()
        rc, out, err = run(command, extra)
        check(f'{how}: no handle sets the clock and no control channel is held',
              rc == 0 and REFUSED.fullmatch(out), (rc, out, err))
        check(f'{how}: the clock did not move', status() == before, before)

    def children(when):
        for how, command, extra in CHILDREN:
            refused(f'{how}, {when}', command, extra)
        # A shell that is a child of the session's shell has no channel to sshd's clock owner.
        # `nofs` makes the session shell start a real child; without it, it reads `absd-sh -c` itself.
        before = status()
        rc, out, err = run(f'nofs /bin/absd-sh -c "clock set {NESTED}" | cat')
        check(f'a nested shell, {when}: clock set finds no session control channel',
              'clock: no session control channel' in out + err and 'software civil time set' not in out + err,
              (rc, out, err))
        check(f'a nested shell, {when}: the clock did not move', status() == before, before)

    try:
        target.setup(work, key.with_suffix('.pub').read_text())
        info = target.start(fresh=True)
        client = sm.Client(work, target.port)
        client.trust(info['public'])
        time.sleep(1.1)  # as mtime-matrix.py: let the cold e1000 setup settle
        source, generation = status()
        check('the boot starts on the hardware clock', (source, generation) == ('rtc-unverified', 1), (source, generation))
        children('first boot')
        rc, out, err = run(f'clock set {ASSERTED}')
        check('the operator sets the clock', rc == 0, (rc, out, err))
        # Read the record now: `logs` and `dmesg` show bounded tails that later commands push it out of.
        text = run('logs -u service.sshd -n 200')[1] + run('dmesg --trace')[1]
        check('the operator request was logged', 'clock request' in text and f'set {ASSERTED}' in text, text[-800:])
        check('the operator setting took effect', status() == ('operator-asserted', generation + 1))
        children('after an operator setting')
        rc, out, err = run('date +%s')
        check('the clock still reads the operator setting',
              rc == 0 and 0 <= int(out) - ASSERTED < 600, (rc, out, err))
        script = '/home/operator/set-clock'
        for line in ('#!/bin/sh', 'clock-write-probe', f'clock set {SCRIPTED}'):
            rc, out, err = run(f"echo '{line}' >> {script}")
            check('ordinary commands write a script', rc == 0, (rc, out, err))
        for how, command in (('by path', script), ('with sh', f'sh {script}')):
            _, before = status()
            rc, out, err = run(command)
            check(f'a script run {how}: its compiled program is still refused',
                  rc == 0 and REFUSED.search(out), (rc, out, err))
            check(f'a script run {how}: its clock set acts as the operator',
                  status() == ('operator-asserted', before + 1), (rc, out, err))
            rc, out, err = run('date +%s')
            check(f'a script run {how}: the clock reads the script setting',
                  rc == 0 and 0 <= int(out) - SCRIPTED < 600, (rc, out, err))
        # A new sshd: sshd ends only with the machine (svc(8)), so halt cleanly and boot again.
        rc, out, err = run('shutdown')
        check('the operator shuts the machine down', rc == 0, (rc, out, err))
        halted, _ = target.proc.communicate(timeout=300)
        check('the served boot ends cleanly',
              halted.strip() == b'3' and 'SERVED SHUTDOWN FINALIZED status=0' in target.serial(), halted)
        target.proc = None
        ssh_absd.LIVE_BOOTS.discard(target)
        info = target.start()
        (work / 'second').mkdir()
        client = sm.Client(work / 'second', target.port)
        client.trust(info['public'])
        time.sleep(1.1)
        check('the second boot starts on the hardware clock', status() == ('rtc-unverified', 1))
        children('second boot')
        print(f'CLOCK AUTHORITY OK checks={checks}', flush=True)
    finally:
        target.stop()
        for path in (key, key.with_suffix('.pub')):
            path.unlink(missing_ok=True)


if __name__ == '__main__':
    main()
