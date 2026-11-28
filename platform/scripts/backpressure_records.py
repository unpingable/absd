"""Validate committed producer-owned timeout records, never infer a witness."""
import json

class Invalid(Exception):
    pass

class Unwitnessed(Exception):
    pass

def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise Invalid('duplicate marker field')
        result[key] = value
    return result

def validate(data, *, boot, nonce, pid, sequence, challenge, total, minimum_offset=0):
    """Empty/partial is pending; a committed record is judged exactly once."""
    if len(data) > 4096:
        raise Invalid('marker too large')
    if not data.endswith(b'\n'):
        return None
    try:
        r = json.loads(data, object_pairs_hook=_object)
    except (ValueError, UnicodeError) as e:
        raise Invalid('malformed committed marker') from e
    fields = {'schema','boot','nonce','pid','sequence','challenge','state','offset','total','timeout','start','end'}
    if not isinstance(r, dict) or set(r) != fields:
        raise Invalid('marker schema mismatch')
    for key in ('schema','pid','sequence','offset','total','timeout','start','end'):
        if type(r[key]) is not int:
            raise Invalid('marker integer type mismatch: '+key)
    for key, value in dict(schema=1,boot=boot,nonce=nonce,pid=pid,sequence=sequence,challenge=challenge,total=total).items():
        if r[key] != value:
            raise Invalid('marker identity mismatch: '+key)
    if r['start'] < 0 or r['end'] < r['start'] or not minimum_offset <= r['offset'] <= total:
        raise Invalid('marker progress or clock mismatch')
    if r['state'] == 'unblocked_complete':
        if r['offset'] != total or r['timeout'] != 0:
            raise Invalid('invalid completion record')
        raise Unwitnessed('producer finished without required blocking witness')
    if r['state'] != 'blocked' or r['timeout'] != -110 or r['offset'] >= total:
        raise Invalid('marker does not identify a timed-out write with bytes remaining')
    return r

class ProbeFailed(Exception):
    pass

def bracket(*, read, live, probe, send, boot, nonce, pid, total, challenge,
            deadline, clock=None, wait=None):
    """Witness two timed-out writes bracketing one management request.

    read(phase, remaining) retains each original response in its caller.
    send writes the fresh challenge onto the original producer's stdin.
    Neither the probe nor a committed invalid marker is retried.
    """
    import time
    clock = clock or time.monotonic
    wait = wait or time.sleep

    def remaining():
        left = deadline - clock()
        if left <= 0 or not live():
            raise Unwitnessed('producer ended, boot changed, or witness deadline expired')
        return left

    def acquire(phase, minimum_offset):
        while True:
            data = read(phase, remaining())
            remaining()  # A late receipt cannot satisfy the deadline.
            record = validate(data, boot=boot,nonce=nonce,pid=pid,sequence=phase,
                              challenge='' if phase==1 else challenge,
                              total=total,minimum_offset=minimum_offset)
            if record is not None:
                return record
            wait(min(.01, remaining()))

    first = acquire(1, 0)
    if not probe(remaining()):
        raise ProbeFailed('independent management request failed')
    remaining()
    send(challenge)
    remaining()
    second = acquire(2, first['offset'])
    remaining()
    return first, second
