"""One host barrier for a target J1 record's explicit projection completion."""
import fsd_capacity
import pathlib
import re
import subprocess
import time
import uuid
from sshd_journal import J1_RECORD, sshd_lines, service_lines

PROJECTED = re.compile(
    r'LOGD PROJECTED boot=([0-9a-f]{32}) collector_pid=([1-9][0-9]*) '
    r'recovered_start=([0-9]+) attempted_through=([0-9]+)')


def _completion(export, boot, sequence):
    if export and not export.endswith(b'\n'):
        return 'error'
    rows = [J1_RECORD.fullmatch(raw) for raw in export.splitlines()]
    if any(row is None or row[1].decode()!=boot or row[5]!=b'service.logd' for row in rows):
        return 'error'
    if any(int(a[2]) >= int(b[2]) for a,b in zip(rows,rows[1:])):
        return 'error'
    # A suppressed fragment cannot be used to reconstruct a completion line.
    if b'[suppressed=' in export:
        return 'error'
    try:
        lines, _ = service_lines(export,b'service.logd')
    except ValueError:
        return 'error'
    outputs = [row for row in rows if row[9] in (b'stdout',b'stderr')]
    if not outputs:
        return 'pending'
    generation = int(outputs[-1][8])
    for seq,pid,stream,line in reversed(lines):
        if pid!=generation or stream!='stdout' or not line.startswith('LOGD PROJECTED'):
            continue
        receipt = PROJECTED.fullmatch(line)
        if receipt is None or receipt[1]!=boot or int(receipt[2])!=pid:
            return 'error'
        start, through = int(receipt[3]), int(receipt[4])
        if start > through or through >= seq:
            return 'error'
        if sequence <= start:
            return 'superseded'
        return 'covered' if sequence <= through else 'pending'
    return 'pending'


def await_sshd_projection(matrix, boot, sequence, absolute_deadline):
    """Wait for this target's explicit, generation-bound completion range.

    Retained history, health and LOGD COLLECTED cannot establish projection
    completion. The caller still performs its original verdict exactly once.
    """
    outcome = _await_sshd_projection(matrix, boot, sequence, absolute_deadline)
    return 'error' if outcome == 'superseded' else outcome


def _await_sshd_projection(matrix, boot, sequence, absolute_deadline):
    if not isinstance(boot,str) or not re.fullmatch('[0-9a-f]{32}',boot) or type(sequence) is not int or sequence<=0:
        return 'error'
    supervisor = getattr(matrix,'boot',None) or matrix.t
    proc = supervisor.proc
    identity = proc.pid
    prefix = pathlib.Path(matrix.work)/('projection-'+uuid.uuid4().hex)
    attempt = 0
    observed = False
    while time.monotonic() < absolute_deadline:
        if supervisor.proc is not proc or proc.pid!=identity or proc.poll() is not None or running_boot(matrix)!=boot:
            return 'error'
        command = (f'/bin/logs -u logd -b {boot} --export' if observed
                   else f'/bin/logs -u sshd -b {boot} --export')
        remaining = absolute_deadline-time.monotonic()
        if remaining<=0:
            return 'timeout'
        receipt = pathlib.Path(str(prefix)+f'-{attempt:04d}')
        attempt += 1
        try:
            rc,out,err = matrix.ssh(command,timeout=remaining)
        except subprocess.TimeoutExpired as error:
            pathlib.Path(str(receipt)+'.stdout').write_bytes(error.output or b'')
            pathlib.Path(str(receipt)+'.stderr').write_bytes(error.stderr or b'')
            pathlib.Path(str(receipt)+'.identity').write_text(f'boot={boot} target_sequence={sequence} timeout=true\n')
            return 'timeout'
        except OSError:
            return 'error'
        pathlib.Path(str(receipt)+'.stdout').write_bytes(out)
        pathlib.Path(str(receipt)+'.stderr').write_bytes(err)
        pathlib.Path(str(receipt)+'.identity').write_text(f'boot={boot} target_sequence={sequence} rc={rc} command={command}\n')
        if time.monotonic() >= absolute_deadline:
            return 'timeout'
        if supervisor.proc is not proc or proc.poll() is not None or running_boot(matrix)!=boot:
            return 'error'
        if rc!=0 or (out and not out.endswith(b'\n')):
            return 'error'
        if observed:
            outcome = _completion(out,boot,sequence)
            if outcome=='covered':
                pathlib.Path(str(prefix)+'.completion').write_bytes(out)
                return 'covered'
            if outcome != 'pending':
                return outcome
        else:
            try:
                sshd_lines(out)
            except ValueError:
                return 'error'
            matches=[]
            for raw in out.splitlines():
                row=J1_RECORD.fullmatch(raw)
                if row is None or row[1].decode()!=boot:
                    return 'error'
                if int(row[2])==sequence:
                    matches.append(row)
            if len(matches)>1:
                return 'error'
            observed=bool(matches)
        time.sleep(min(.05,max(0,absolute_deadline-time.monotonic())))
    return 'timeout'


def running_boot(matrix):
    supervisor = getattr(matrix, 'boot', None) or matrix.t
    console = supervisor.text if hasattr(supervisor, 'text') else supervisor.serial
    text = console().split('ABSD KERNEL BOOT\n')[-1]
    try:
        return fsd_capacity.boot_identity(text)
    except ValueError:
        return None


def await_sshd_targets(matrix, boot, predicates, absolute_deadline, *, refresh=False):
    """Acquire current-boot target lines and wait for explicit projection.

    A caller that accepts interchangeable witnesses may reacquire all targets
    after a collector restart excludes the observed witness from its range.
    The original boot and deadline still apply.
    """
    if not predicates or not boot or running_boot(matrix) != boot:
        return 'error'
    prefix = pathlib.Path(matrix.work) / ('projection-target-'+uuid.uuid4().hex)
    identities = prefix.with_suffix('.identity')
    attempt = 0
    after = 0
    while time.monotonic() < absolute_deadline:
        if running_boot(matrix) != boot:
            return 'error'
        remaining = absolute_deadline-time.monotonic()
        if remaining <= 0:
            return 'timeout'
        try:
            rc, out, err = matrix.ssh(f'/bin/logs -u sshd -b {boot} --export', timeout=remaining)
        except subprocess.TimeoutExpired as error:
            receipt = pathlib.Path(str(prefix)+f'-{attempt:04d}')
            pathlib.Path(str(receipt)+'.stdout').write_bytes(error.output or b'')
            pathlib.Path(str(receipt)+'.stderr').write_bytes(error.stderr or b'')
            pathlib.Path(str(receipt)+'.identity').write_text(f'boot={boot} timeout=true\n')
            return 'timeout'
        except OSError:
            return 'error'
        receipt = pathlib.Path(str(prefix)+f'-{attempt:04d}')
        attempt += 1
        pathlib.Path(str(receipt)+'.stdout').write_bytes(out)
        pathlib.Path(str(receipt)+'.stderr').write_bytes(err)
        if time.monotonic() >= absolute_deadline:
            return 'timeout'
        if rc != 0 or (out and not out.endswith(b'\n')):
            return 'error'
        try:
            lines, _ = sshd_lines(out)
        except ValueError:
            return 'error'
        if any((row := J1_RECORD.fullmatch(raw)) is None or row[1].decode() != boot
               for raw in out.splitlines()):
            return 'error'
        matches = [[seq for seq, stream, line in lines if seq > after and stream in ('stdout','stderr') and predicate(line)]
                   for predicate in predicates]
        if all(matches):
            sequence = max(max(group) for group in matches)
            with identities.open('a') as stream:
                stream.write(f'boot={boot} target_sequence={sequence}\n')
            outcome = _await_sshd_projection(matrix, boot, sequence, absolute_deadline)
            if outcome != 'superseded':
                return outcome
            if not refresh:
                return 'error'
            after = sequence
        time.sleep(min(.05,max(0,absolute_deadline-time.monotonic())))
    return 'timeout'
