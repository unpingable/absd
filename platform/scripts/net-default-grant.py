#!/usr/bin/env python3
"""The interactive default grant on a served boot: seen, used, revoked.

One disposable machine whose image brings no /etc/net-access.conf. Over SSH,
as the operator:

  1. `config show net-access`, /etc/net-access.conf and `net-status` all show
     the built-in interactive default as the stored policy of generation 1;
  2. `net fetch` reaches ports 80 and 443 of a public name through it, while
     another port and a literal address are refused by the policy;
  3. `config apply` of a header-only policy revokes it, and the same fetch is
     then refused before any lookup, with `net-status` naming the new source;
     `config migrate` refuses to replace that explicit refusal, as it refused
     to replace the default;
  4. the revocation holds across a reboot (the default is not given again);
  5. applying the saved text grants it again.

With --legacy it instead stages an installation older than the net-access
component: a four-file configuration generation and its own, narrower
/etc/net-access.conf (one exact host, port 443, remote sessions). The new
sshd must keep exactly that policy: the host is reached, port 80 and another
name (both in the default) are refused, `config migrate` refuses, and the
first `config apply` of net-access supersedes the file.

This run needs real outbound networking and a resolver behind QEMU's user
network: NAME is resolved and its port 80 or 443 is contacted, once per fetch
that is expected to pass. There is no root store yet, so the client is the plain
`fetch` and what it sends to port 443 is not HTTPS: the checks are the
issuer's decisions (resolved, granted, refused) and not the answer. A fetch
that was admitted may therefore end with any status but 3.
"""

import os as _oracle_os
import sys as _oracle_sys

if not __debug__ or (not _oracle_sys.flags.ignore_environment and _oracle_os.environ.get("PYTHONOPTIMIZE")):
    raise SystemExit("net-default-grant: optimized Python is refused")

import argparse
from pathlib import Path
import re
import sys
import threading
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import importlib.util
import ssh_absd

spec = importlib.util.spec_from_file_location('ssh_matrix', HERE / 'ssh-matrix.py')
sm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sm)

def _oracle_require(condition, message=None):
    """Keep verdict checks and lazy AssertionError diagnostics under optimization."""
    if not condition:
        if message is None:
            raise AssertionError("oracle check failed")
        raise AssertionError(message())


DEFAULT = (b'absd-net-access/1\nresolver 10.0.2.3\nallow any 80 443 for remote\n'
           b'allow any 80 443 for local\nbytes 67108864\n')
MINTED = 'APPNET GRANT minted'
REFUSED_STATUS = 3


class Target(ssh_absd.AbsdTarget):
    def sshd_iso(self, regenerate=False):
        return self.iso(0, self.root / 'sshd.elf', options='net fsd served', server=self.root / 'absd-fsd.elf')

    def files(self, authorized):
        # No /etc/net-access.conf: the machine starts on the built-in default.
        files = super().files(authorized)
        _oracle_require(not any(path == '/etc/net-access.conf' for path, _ in files),
                        lambda: 'the base image brings an /etc/net-access.conf, so it would not start on the default')
        # appnet-probe is a test program, installed here only: its `across` mode is
        # the command that is still running when the policy changes.
        return files + [('/bin/fetch', (self.root / 'commands/fetch').read_bytes()),
                        ('/bin/appnet-probe', (self.root / 'appnet-probe.elf').read_bytes())]


class LegacyTarget(Target):
    """A disk as an sshd older than the component left it: managed
    configuration with four files, and the image's own policy file."""

    def legacy_policy(self):
        return f'absd-net-access/1\nresolver 10.0.2.3\nallow {self.name} 443 for remote\n'.encode()

    def installed(self, authorized):
        import config_generation as cfg
        import release_record as rr
        files = [(path, rr.selected_bytes(self.release_id, True) if path == rr.SELECTED else data)
                 for path, data in super().installed(authorized)]
        _oracle_require(any(path == rr.SELECTED for path, _ in files),
                        lambda: 'the image layout has no selection marker to replace')
        generation = [b'address 10.0.2.15\nnetmask 255.255.255.0\ngateway 10.0.2.2\n', b'# existing sshd defaults\n',
                      authorized.encode(), b'absd\n']
        files += [(cfg.generation_path(1, index), data) for index, data in enumerate(generation)]
        files += [(cfg.SELECTOR, cfg.State(2, 1, 0, 0, 2).encode()), ('/etc/net-access.conf', self.legacy_policy())]
        return files


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--platform', required=True)
    p.add_argument('--kernel', required=True)
    p.add_argument('--work', required=True)
    p.add_argument('--qemu', required=True)
    p.add_argument('--legacy', action='store_true', help='stage and check an installation older than the component')
    p.add_argument('--name', default='example.org', help='a public name that listens on ports 80 and 443')
    args = p.parse_args()
    args.shell = str(Path(args.platform) / 'commands/absd-sh')
    args.boot_seconds = 900
    work = Path(args.work).resolve()
    work.mkdir(mode=0o700, parents=True, exist_ok=False)
    target = LegacyTarget(args) if args.legacy else Target(args)
    target.name = args.name
    key = sm.keygen(work / 'id_net_operator')
    url = f'http://{args.name}:443/'
    checks = 0

    def check(name, ok, detail=''):
        nonlocal checks
        print(('ok ' if ok else 'FAIL ') + name, flush=True)
        if not ok:
            raise RuntimeError(f'{name}: {detail}')
        checks += 1

    def run(command):
        rc, out, err = client.run(key, command, timeout=180)
        return rc, out.decode(errors='replace'), err.decode(errors='replace')

    def minted():
        # sshd's console records. /var/log/sshd rotates and is written a moment
        # after the reply, so a count taken from it right after a fetch can be short.
        deadline = time.monotonic() + 5
        count = target.output().count(MINTED)
        while time.monotonic() < deadline:
            time.sleep(0.5)
            again = target.output().count(MINTED)
            if again == count:
                break
            count = again
        return count

    def show():
        rc, out, err = run('config show')
        fields = dict(field.split('=', 1) for field in out.split() if '=' in field)
        check('config show answers', rc == 0 and {'revision', 'stored-good', 'observed-active'} <= fields.keys(), (rc, out, err))
        return fields

    def policy():
        rc, out, err = run('config show net-access')
        check('config show net-access answers', rc == 0 and 'net-access desired input:' in out, (rc, out, err))
        return out.split('net-access desired input:', 1)[1].lstrip('\n')

    def status_lines(what, wanted):
        # The sample is retained: a change is published with sshd's next device read.
        deadline = time.monotonic() + 60
        while True:
            rc, out, err = run('net-status')
            lines = [line for line in out.splitlines() if line.startswith('application ')]
            if rc == 0 and wanted(lines):
                return check(what, True)
            if time.monotonic() > deadline:
                return check(what, False, (rc, out, err))
            time.sleep(1)

    def apply(file, expected):
        fields = show()
        rc, out, err = run(f"config apply {fields['revision']} net-access {file}")
        check(f'config apply net-access {file} is committed', rc == 0 and 'immediate apply committed' in out, (rc, out, err))
        generation = str(int(fields['stored-good']) + 1)
        deadline = time.monotonic() + 30
        while True:
            fields = show()
            if (fields['stored-good'], fields['observed-active']) == (generation, generation):
                break
            if time.monotonic() > deadline:
                check('the applied generation becomes active', False, fields)
            time.sleep(0.5)
        check('config show net-access prints what was applied', policy().encode() == expected, policy())
        return generation

    def migrate_refused(when, reason, expected):
        fields = show()
        rc, out, err = run(f"config migrate {fields['revision']} net-access")
        check(f'{when}: config migrate refuses ({reason})', rc != 0 and reason in out + err, (rc, out, err))
        after = show()
        check(f'{when}: the refused migration changed nothing',
              (after['revision'], after['stored-good']) == (fields['revision'], fields['stored-good'])
              and policy().encode() == expected, (after, policy()))

    def fetch_admitted(when, url=url):
        before = minted()
        rc, out, err = run(f'net fetch {url} /home/operator/fetched')
        check(f'{when}: the name is resolved and {url} is granted',
              rc != REFUSED_STATUS and f'fetch: {args.name} is ' in err and minted() == before + 1, (rc, out, err))
        # The connection reached the peer if the client got as far as an HTTP answer;
        # either way the line says what plain HTTP cannot establish.
        results = [line for line in err.splitlines() if line.startswith('fetch: http') and ' bytes=' in line]
        if results:
            check(f'{when}: the result line is labelled unauthenticated', results[-1].endswith(' unauthenticated'), err)

    def fetch_refused(when, target_url, reason):
        before = minted()
        rc, out, err = run(f'net fetch {target_url}')
        check(f'{when}: {target_url} is refused ({reason})',
              rc == REFUSED_STATUS and f'refused: {reason}' in err and minted() == before, (rc, out, err))

    try:
        target.setup(work, key.with_suffix('.pub').read_text())
        info = target.start(fresh=True)
        client = sm.Client(work, target.port)
        client.trust(info['public'])
        time.sleep(1.1)  # as mtime-matrix.py: let the cold e1000 setup settle
        if args.legacy:
            legacy = target.legacy_policy()
            fields = show()
            check('the older installation runs its own generation 1', (fields['stored-good'], fields['observed-active']) == ('1', '1'), fields)
            rc, out, err = run('config show net-access')
            check('config show says the machine\'s own file is in force, and prints it',
                  rc == 0 and "not stored in the configuration; this machine's own /etc/net-access.conf is in force:\n"
                  + legacy.decode() in out, (rc, out, err))
            rc, out, err = run('cat /etc/net-access.conf')
            check('/etc/net-access.conf is still that file', rc == 0 and out.encode() == legacy, (rc, out, err))
            status_lines('net-status names the file, not the default', lambda lines: lines[:1] == [
                'application network: /etc/net-access.conf, configuration generation 1'])
            # Exactly what it could reach before: the one host on 443, nothing the default would add.
            fetch_admitted('on the legacy policy')
            fetch_refused('on the legacy policy', f'http://{args.name}/', 'port not allowed by policy')
            fetch_refused('on the legacy policy', f'http://www.{args.name}:443/', 'destination not allowed by policy')
            rc, out, err = run(f"config migrate {fields['revision']} net-access")
            check('config migrate refuses to replace the legacy policy', rc != 0 and 'migrate never replaces one' in out + err, (rc, out, err))
            after = show()
            check('the refused migration changed nothing', after == fields, (fields, after))
            rc, out, err = run('cat /etc/net-access.conf')
            check('the legacy policy is still in force after the refusal', rc == 0 and out.encode() == legacy, (rc, out, err))
            fetch_refused('after the refused migration', f'http://www.{args.name}:443/', 'destination not allowed by policy')
            # The first Apply of net-access supersedes the file.
            rc, out, err = run('echo absd-net-access/1 > /home/operator/deny.conf')
            check('the operator writes a policy that allows nothing', rc == 0, (rc, out, err))
            apply('/home/operator/deny.conf', b'absd-net-access/1\n')
            rc, out, err = run('cat /etc/net-access.conf')
            check('/etc/net-access.conf is now the applied policy', rc == 0 and out == 'absd-net-access/1\n', (rc, out, err))
            fetch_refused('after the Apply', url, 'destination not allowed by policy')
            print(f'NET LEGACY POLICY OK checks={checks}', flush=True)
            return

        # 1. The grant is a stored, visible policy.
        fields = show()
        check('the first boot created generation 1 and runs it', (fields['stored-good'], fields['observed-active']) == ('1', '1'), fields)
        check('config show net-access prints the interactive default', policy().encode() == DEFAULT, policy())
        rc, out, err = run('cat /etc/net-access.conf')
        check('/etc/net-access.conf is that policy', rc == 0 and out.encode() == DEFAULT, (rc, out, err))
        status_lines('net-status names the built-in default and the grants against capacity', lambda lines: lines == [
            'application network: built-in interactive default (any name, ports 80 and 443), configuration generation 1',
            'application grants: 0 live of 6 at sample'])
        rc, out, err = run('ls /etc')
        check('/etc lists it beside the other managed components',
              rc == 0 and out.split() == ['hostname', 'motd', 'net-access.conf', 'network.conf', 'sshd.conf'], (rc, out, err))
        rc, out, err = run('cat /etc/net-access.conf > /home/operator/default.conf')
        check('the operator saves the policy text', rc == 0, (rc, out, err))

        # 2. Used: ports 80 and 443 of a public name, and nothing else.
        fetch_admitted('on the default')
        fetch_admitted('on the default', f'http://{args.name}/')
        fetch_refused('on the default', f'http://{args.name}:8080/', 'port not allowed by policy')
        migrate_refused('on the default', 'already has a policy', DEFAULT)
        fetch_refused('on the default', 'http://192.0.2.1:443/', 'destination not allowed by policy')

        # 3. Revoked through config, with a command running across the change.
        rc, out, err = run('echo absd-net-access/1 > /home/operator/deny.conf')
        check('the operator writes a policy that allows nothing', rc == 0, (rc, out, err))
        across = {}
        probe = threading.Thread(target=lambda: across.update(result=run(f'net appnet-probe across {args.name} 443 25')))
        probe.start()
        time.sleep(6)  # the probe has its lookup and its grant, and is waiting
        revoked = apply('/home/operator/deny.conf', b'absd-net-access/1\n')
        probe.join(timeout=200)
        rc, out, err = across.get('result', (None, '', 'the probe did not return'))
        check('a command was running, holding a grant, when the policy changed', 'PROBE HOLDING' in out, (rc, out, err))
        check('that running command gets no further lookup or connection under the old policy',
              rc == 0 and 'PROBE ACROSS resolve=[no network access policy' in out
              and 'open=[no network access policy' in out, (rc, out, err))
        check('sshd retired its scope for the policy change', 'APPNET FENCE reason=policy' in target.output(), '')
        fetch_refused('after the revocation', url, 'destination not allowed by policy')
        fetch_refused('after the revocation', f'http://{args.name}/', 'destination not allowed by policy')
        migrate_refused('after the revocation', 'including one that refuses everything', b'absd-net-access/1\n')
        status_lines('net-status names the applied policy', lambda lines: lines[:1] == [
            f'application network: /etc/net-access.conf, configuration generation {revoked}'])
        rc, out, err = run('cat /etc/net-access.conf')
        check('/etc/net-access.conf is the applied policy', rc == 0 and out == 'absd-net-access/1\n', (rc, out, err))

        # 4. A reboot does not give the default back.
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
        fields = show()
        check('the second boot runs the revoked generation', (fields['stored-good'], fields['observed-active']) == (revoked, revoked), fields)
        check('its policy is still the applied one', policy() == 'absd-net-access/1\n', policy())
        fetch_refused('on the second boot', url, 'destination not allowed by policy')
        migrate_refused('on the second boot', 'including one that refuses everything', b'absd-net-access/1\n')

        # 5. Granted again, by the same act.
        granted = apply('/home/operator/default.conf', DEFAULT)
        status_lines('net-status names the default again', lambda lines: lines[:1] == [
            f'application network: built-in interactive default (any name, ports 80 and 443), configuration generation {granted}'])
        fetch_admitted('granted again')
        print(f'NET DEFAULT GRANT OK checks={checks}', flush=True)
    finally:
        target.stop()
        for path in (key, key.with_suffix('.pub')):
            path.unlink(missing_ok=True)


if __name__ == '__main__':
    main()
