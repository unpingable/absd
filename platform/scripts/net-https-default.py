#!/usr/bin/env python3
"""HTTPS by default on a served boot: fetched, refused, revoked.

One disposable machine whose image brings no /etc/net-access.conf, no
/etc/https-fetch.conf and no issuer: only /bin/https-fetch. Over SSH, as the
operator:

  1. `net https-fetch --trust` names the built-in root store, and the policy
     in force is the interactive default;
  2. `net https-fetch` fetches a public file whose SHA-256 this tree pins
     (the cfg-if crate archive, tls/PIN.json), and the file read back over
     SSH has that digest;
  3. the same command without the `net` prefix has no request channel and is
     refused before any lookup;
  4. a public name whose certificate does not cover it is refused as
     WRONG_NAME, and with the clock set after or before every certificate's
     validity the good server is refused as EXPIRED or NOT_YET_VALID;
     nothing is published in either case;
  5. `config apply` of a header-only policy revokes the grant: the fetch is
     refused before any lookup; applying the saved default grants it again.

With --pinned the image also carries a pinned issuer profile, as a restricted
or upgraded installation would: `--trust` names it, and the public file is
refused before any lookup because its server is not in the profile.

sshd states the trust mode on the command's request channel, from the
machine's own /etc, and the command refuses when its own view disagrees. On
both images the command is also started with `nofs`, which hides /etc: on the
pinned image that is refused (a hidden profile must not read as no profile),
on the other the statement is still the root store. A child given mounts
that omit /etc, or a mount below it, reaches the same comparison and is a
host case only; the shell has no word for it.

With --default-profile, an ordinary operator fetches the same Lua source
directly through the installed default. The test applies no policy changes.

With --connected-profile, the image instead starts with an explicit deny
policy. The operator adds the Lua source mirror, downloads the pinned source,
observes refusal for another host, then removes the grant and observes refusal
for the previously allowed mirror. This mode contacts www.lua.org once.

This run needs real outbound networking and a resolver behind QEMU's user
network. It contacts static.crates.io (three fetches of about 9 KiB that are
expected to pass, two that fail in the handshake) and the wrong-name host
(one handshake). An untrusted root is not among the native cases: no public
server known to this script offers one over TLS 1.3. That case, the chain
cases and the pinned-issuer handshakes are host checks
(scripts/test-https-fetch-peer.py).
"""

import os as _oracle_os
import sys as _oracle_sys

if not __debug__ or (not _oracle_sys.flags.ignore_environment and _oracle_os.environ.get("PYTHONOPTIMIZE")):
    raise SystemExit("net-https-default: optimized Python is refused")

import argparse
import hashlib
import json
from pathlib import Path
import sys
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
DENY = b'absd-net-access/1\n'
MIRROR = 'www.lua.org'
MIRROR_POLICY = DENY + f'resolver 10.0.2.3\nallow {MIRROR} 443 for remote\n'.encode()
MINTED = 'APPNET GRANT minted'
PROFILE = b'issuer-spki=' + b'11' * 32 + b'\nserver=sources.example:443\n'
YEAR_2040 = 2208988800
EARLY_2026 = 1767312000


class Target(ssh_absd.AbsdTarget):
    pinned = False
    connected_profile = False

    def sshd_iso(self, regenerate=False):
        return self.iso(0, self.root / 'sshd.elf', options='net fsd served', server=self.root / 'absd-fsd.elf')

    def files(self, authorized):
        files = super().files(authorized)
        provisioned = [path for path, _ in files
                       if path in ('/etc/net-access.conf', '/etc/https-fetch.conf', '/etc/https-issuer.der')]
        _oracle_require(not provisioned, lambda: f'the base image already provisions {provisioned}')
        files = files + [('/bin/https-fetch', (self.root / 'https-fetch.elf').read_bytes())]
        if self.connected_profile:
            files += [('/etc/net-access.conf', DENY)]
        if self.pinned:
            files += [('/etc/https-fetch.conf', PROFILE), ('/etc/https-issuer.der', b'not consulted in this run\n')]
        return files


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--platform', required=True)
    p.add_argument('--kernel', required=True)
    p.add_argument('--work', required=True)
    p.add_argument('--qemu', required=True)
    variants = p.add_mutually_exclusive_group()
    variants.add_argument('--default-profile', action='store_true',
                          help='fetch from the example mirror under the ordinary default policy')
    variants.add_argument('--connected-profile', action='store_true',
                          help='boot offline, then apply and revoke an exact mirror policy')
    variants.add_argument('--pinned', action='store_true', help='stage a pinned issuer profile and check that it is kept')
    p.add_argument('--wrong-name', default='a.b.github.io',
                   help='a public name served over TLS 1.3 with a certificate that does not cover it')
    args = p.parse_args()
    args.shell = str(Path(args.platform) / 'commands/absd-sh')
    args.boot_seconds = 900
    work = Path(args.work).resolve()
    work.mkdir(mode=0o700, parents=True, exist_ok=False)
    target = Target(args)
    target.pinned = args.pinned
    target.connected_profile = args.connected_profile
    pins = json.loads((Path(args.platform) / 'tls/PIN.json').read_text())['packages']
    [digest] = [row['checksum'] for row in pins if (row['name'], row['version']) == ('cfg-if', '1.0.4')]
    url = 'https://static.crates.io/crates/cfg-if/cfg-if-1.0.4.crate'
    length = 9360
    if args.connected_profile or args.default_profile:
        url = f'https://{MIRROR}/ftp/lua-5.4.9.tar.gz'
        digest = '2335b6c582a52654f94612bf10d2f4672805d05329aa6568b1d8cd9e5c6fb8e6'
        length = 373429
    key = sm.keygen(work / 'id_https_operator')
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

    def absent(when, name):
        rc, out, err = run(f'cat /home/operator/{name}')
        check(f'{when}: nothing was published as {name}', rc != 0 and not out, (rc, out, err))
        rc, out, err = run('ls /home/operator')
        check(f'{when}: no output or staging file is left', rc == 0 and name not in out.split()
              and '.https-fetch-' not in out, (rc, out, err))

    def fetched(when, name):
        before = minted()
        rc, out, err = run(f'net https-fetch {url} /home/operator/{name}')
        check(f'{when}: net https-fetch publishes the file with the pinned SHA-256',
              rc == 0 and out.strip() == f'https-fetch bytes={length} sha256={digest}' and minted() == before + 1, (rc, out, err))
        # Read back over SSH and hashed here, independently of the client's own line.
        rc, body, err = client.run(key, f'cat /home/operator/{name}', timeout=180)
        check(f'{when}: the published file, read back, has that SHA-256',
              rc == 0 and len(body) == length and hashlib.sha256(body).hexdigest() == digest, (rc, len(body), err))

    def handshake_refused(when, target_url, code, name):
        before = minted()
        rc, out, err = run(f'net https-fetch {target_url} /home/operator/{name}')
        check(f'{when}: {target_url} is granted, reached and refused in the handshake as {code}',
              rc != 0 and not out.strip() and f' TLS={code} ' in err and 'CERTIFICATE' in err
              and minted() == before + 1, (rc, out, err))
        absent(when, name)

    def refused_unasked(when, command, reason, name):
        before = minted()
        rc, out, err = run(command)
        check(f'{when}: refused before any lookup ({reason})',
              rc != 0 and not out.strip() and reason in err and minted() == before, (rc, out, err))
        absent(when, name)

    def hidden(when):
        # `nofs` starts the command with no filesystem, so /etc/https-fetch.conf reads
        # as not found whether or not the machine has one. sshd, which states the trust
        # mode on the command's request channel, reads the machine's own /etc.
        before = minted()
        rc, out, err = run('net nofs https-fetch --trust')
        if args.pinned:
            check(f'{when}: with /etc hidden, --trust is refused on sshd\'s statement and names no trust',
                  rc != 0 and not out.strip() and 'TRUST_MISMATCH: this machine pins an issuer' in err, (rc, out, err))
        else:
            check(f'{when}: with /etc hidden, --trust still names the root store, as sshd states it',
                  rc == 0 and out.startswith('https-fetch trust: built-in root store, '), (rc, out, err))
        rc, out, err = run(f'net nofs https-fetch {url} /home/operator/hidden')
        # With no filesystem the output cannot even be staged, on either image, and
        # staging comes first; the trust refusal itself is the --trust check above.
        reason = 'https-fetch: output'
        check(f'{when}: with no filesystem, a fetch stops before any lookup',
              rc != 0 and not out.strip() and reason in err and 'TLS=' not in err and minted() == before, (rc, out, err))
        absent(when, 'hidden')
        rc, out, err = run('https-fetch --trust')
        check(f'{when}: without the net prefix there is nobody to ask, and --trust refuses',
              rc != 0 and not out.strip() and 'start with the shell net prefix' in err, (rc, out, err))

    try:
        target.setup(work, key.with_suffix('.pub').read_text())
        info = target.start(fresh=True)
        client = sm.Client(work, target.port)
        client.trust(info['public'])
        time.sleep(1.1)  # as mtime-matrix.py: let the cold e1000 setup settle

        fields = show()
        check('the first boot created generation 1 and runs it', (fields['stored-good'], fields['observed-active']) == ('1', '1'), fields)
        if args.connected_profile:
            check('the shipped policy refuses all destinations', policy().encode() == DENY, policy())
            refused_unasked('before opt-in', f'net https-fetch {url} /home/operator/offline',
                            'destination not allowed by policy', 'offline')
            rc, out, err = run("printf '%s\\n' 'absd-net-access/1' 'resolver 10.0.2.3' "
                               f"'allow {MIRROR} 443 for remote' > /home/operator/mirror.conf")
            check('the operator writes an exact destination rule', rc == 0, (rc, out, err))
            apply('/home/operator/mirror.conf', MIRROR_POLICY)
            rc, out, err = run('net https-fetch --trust')
            check('the public root store is the explicit trust choice',
                  rc == 0 and 'built-in root store' in out, (rc, out, err))
            fetched('after enabling the named mirror', 'lua.tar.gz')
            refused_unasked('another destination', 'net https-fetch https://static.crates.io/ /home/operator/other',
                            'destination not allowed by policy', 'other')
            rc, out, err = run('echo absd-net-access/1 > /home/operator/deny.conf')
            check('the operator writes an offline policy', rc == 0, (rc, out, err))
            apply('/home/operator/deny.conf', DENY)
            refused_unasked('after removing the mirror', f'net https-fetch {url} /home/operator/revoked',
                            'destination not allowed by policy', 'revoked')
            print(f'NET HTTPS CONNECTED PROFILE OK checks={checks}', flush=True)
            return

        check('the policy in force is the interactive default', policy().encode() == DEFAULT, policy())
        if args.default_profile:
            fetched('ordinary fetch before any policy changes', 'lua.tar.gz')
            print(f'NET HTTPS INTERACTIVE DEFAULT OK checks={checks}', flush=True)
            return
        rc, out, err = run('ls /bin/https-fetch')
        check('https-fetch is an installed command', rc == 0 and out.strip() == '/bin/https-fetch', (rc, out, err))
        rc, out, err = run('ls /etc')
        names = out.split()

        if args.pinned:
            check('/etc holds the pinned profile and its issuer',
                  rc == 0 and {'https-fetch.conf', 'https-issuer.der'} <= set(names), (rc, out, err))
            rc, out, err = run('net https-fetch --trust')
            check('net https-fetch --trust names the pinned issuer and not the root store',
                  rc == 0 and out.strip() == 'https-fetch trust: pinned issuer, /etc/https-fetch.conf and /etc/https-issuer.der',
                  (rc, out, err))
            refused_unasked('with a pinned profile', f'net https-fetch {url} /home/operator/pinned',
                            'server and port are outside the provisioned TLS profile', 'pinned')
            hidden('with a pinned profile')
            rc, out, err = run('echo x > /etc/https-fetch.conf')
            check('a session cannot rewrite the profile', rc != 0, (rc, out, err))
            rc, out, err = run('rm /etc/https-fetch.conf')
            check('a session cannot remove the profile', rc != 0, (rc, out, err))
            rc, out, err = run('net https-fetch --trust')
            check('the pinned issuer is still what decides', rc == 0 and 'pinned issuer' in out, (rc, out, err))
            print(f'NET HTTPS PINNED KEPT OK checks={checks}', flush=True)
            return

        # 1. Nothing is provisioned, and the trust in force is visible.
        check('/etc has no trust profile, issuer or anything else provisioned',
              rc == 0 and names == ['hostname', 'motd', 'net-access.conf', 'network.conf', 'sshd.conf'], (rc, out, err))
        rc, out, err = run('net https-fetch --trust')
        check('net https-fetch --trust names the built-in root store',
              rc == 0 and out.startswith('https-fetch trust: built-in root store, ') and ' roots, sha256=' in out
              and 'webpki-roots' in out, (rc, out, err))
        print('trust: ' + out.strip(), flush=True)
        hidden('with nothing provisioned')
        rc, out, err = run('cat /etc/net-access.conf > /home/operator/default.conf')
        check('the operator saves the policy text', rc == 0, (rc, out, err))

        # 2. A public file, with no provisioning.
        fetched('on a fresh install', 'first')
        refused_unasked('an existing output', f'net https-fetch {url} /home/operator/first', 'output already exists', 'none')

        # 3. No channel, no fetch.
        refused_unasked('without the net prefix', f'https-fetch {url} /home/operator/unasked',
                        'start with the shell net prefix', 'unasked')

        # 4. A certificate for another name, and certificates outside their validity.
        handshake_refused('wrong name', f'https://{args.wrong_name}/', 'WRONG_NAME', 'wrong')
        rc, out, err = run(f'clock set {YEAR_2040}')
        check('the operator sets the clock to 2040', rc == 0, (rc, out, err))
        handshake_refused('clock after every validity period', url, 'EXPIRED', 'late')
        rc, out, err = run(f'clock set {EARLY_2026}')
        check('the operator sets the clock to January 2026', rc == 0, (rc, out, err))
        handshake_refused('clock before the validity period', url, 'NOT_YET_VALID', 'early')
        rc, out, err = run(f'clock set {int(time.time())}')
        check('the operator sets the clock to the present', rc == 0, (rc, out, err))
        fetched('with the clock right again', 'second')

        # 5. Revoked through config, and granted again.
        rc, out, err = run('echo absd-net-access/1 > /home/operator/deny.conf')
        check('the operator writes a policy that allows nothing', rc == 0, (rc, out, err))
        apply('/home/operator/deny.conf', b'absd-net-access/1\n')
        refused_unasked('after the revocation', f'net https-fetch {url} /home/operator/revoked',
                        'destination not allowed by policy', 'revoked')
        rc, out, err = run('net https-fetch --trust')
        check('revoking the grant leaves the trust selection alone', rc == 0 and 'built-in root store' in out, (rc, out, err))
        apply('/home/operator/default.conf', DEFAULT)
        fetched('granted again', 'third')
        print(f'NET HTTPS DEFAULT OK checks={checks}', flush=True)
    finally:
        target.stop()
        for path in (key, key.with_suffix('.pub')):
            path.unlink(missing_ok=True)


if __name__ == '__main__':
    main()
