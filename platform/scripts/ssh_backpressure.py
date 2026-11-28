"""ABSD slow-reader consumer for the separately identified producer fixture."""
import fsd_capacity
import subprocess
import time
import uuid

import backpressure_records as records


def current_boot(target):
    """Coherent identity from the native matrix's one serial file per boot.

    Concatenated histories or an internal reset in that same file refuse;
    this observer deliberately does not choose the newest of two boots.
    """
    try:
        return fsd_capacity.boot_identity(target.serial())
    except ValueError as error:
        raise records.Unwitnessed('no coherent complete FSD boot identity: ' + str(error)) from error


def run(matrix, timeout):
    t = matrix.t
    if not getattr(t, 'backpressure_fixture', None):
        raise records.Unwitnessed('separately built backpressure fixture was not supplied')
    producer = t.proc
    boot = current_boot(t)
    identity = (producer.pid, t.boots, boot)
    nonce = uuid.uuid4().hex
    challenge = uuid.uuid4().hex
    paths = [f'/home/operator/backpressure-{nonce}-{phase}.json' for phase in (1, 2)]
    deadline = time.monotonic() + timeout
    sequence = 0

    def live():
        return (t.proc is producer and producer.poll() is None
                and (producer.pid, t.boots, current_boot(t)) == identity)

    def remaining():
        left = deadline - time.monotonic()
        if left <= 0 or not live():
            raise records.Unwitnessed('producer identity changed or acquisition deadline expired')
        return left

    def query(command, stdin=b''):
        nonlocal sequence
        rc, out, err = matrix.ssh(command, stdin=stdin, timeout=remaining())
        prefix = matrix.work / f'backpressure-{nonce}-{sequence:04d}'
        sequence += 1
        prefix.with_suffix('.stdout').write_bytes(out)
        prefix.with_suffix('.stderr').write_bytes(err)
        prefix.with_suffix('.identity').write_text(f'boot={boot} command={command} rc={rc}\n')
        remaining()
        if rc != 0:
            raise records.Invalid(f'marker command failed rc={rc}: {err!r}')
        return out

    for path in paths:
        if query(f'cat > {path}') != b'' or query(f'cat {path}') != b'':
            raise records.Invalid('new marker path was not acknowledged empty')
    before = set(t.backpressure_children())
    size = t.backpressure_bytes
    command = f'/bin/backpressure-witness {boot} {nonce} {paths[0]} {paths[1]} {size}'
    slow = subprocess.Popen(matrix.client.base(matrix.op) + [command], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    child = None
    collected = False
    try:
        while child is None:
            remaining()
            if slow.poll() is not None:
                raise records.Unwitnessed('output producer ended before its spawn was observed')
            candidates = set(t.backpressure_children()) - before
            if len(candidates) > 1:
                raise records.Unwitnessed('ambiguous output producer identity')
            if candidates:
                child = int(candidates.pop())
                break
            time.sleep(min(.01, remaining()))

        def running():
            return live() and slow.poll() is None

        def send(value):
            slow.stdin.write(value.encode() + b'\n')
            slow.stdin.flush()

        def probe(left):
            rc, out, err = matrix.ssh('echo alive', timeout=left)
            prefix = matrix.work / f'backpressure-{nonce}-probe'
            prefix.with_suffix('.stdout').write_bytes(out)
            prefix.with_suffix('.stderr').write_bytes(err)
            prefix.with_suffix('.identity').write_text(f'boot={boot} pid={child} rc={rc}\n')
            return rc == 0 and out == b'alive\n'

        records.bracket(read=lambda phase, left: query(f'cat {paths[phase-1]}'),
                        live=running, probe=probe, send=send, boot=boot, nonce=nonce,
                        pid=child, total=size, challenge=challenge, deadline=deadline)
        matrix.check('listener serves between two witnessed output-write timeouts', True)
        out, err = slow.communicate(timeout=300)
        collected = True
        (matrix.work / f'slow-reader-{nonce}.stdout').write_bytes(out)
        (matrix.work / f'slow-reader-{nonce}.stderr').write_bytes(err)
        matrix.check(f'stalled reader then receives all {size} bytes',
                     slow.returncode == 0 and out == b'\0' * size,
                     f'rc={slow.returncode} len={len(out)} err={err!r}')
        t.check_memory_bound(matrix)
    finally:
        if slow.poll() is None:
            slow.kill()
        if not collected:
            out, err = slow.communicate(timeout=30)
            (matrix.work / f'slow-reader-{nonce}.stdout').write_bytes(out)
            (matrix.work / f'slow-reader-{nonce}.stderr').write_bytes(err)
        (matrix.work / f'slow-reader-{nonce}.identity').write_text(
            f'target={identity} child={child} client_pid={slow.pid}\n')
