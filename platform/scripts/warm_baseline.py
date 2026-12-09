"""Bounded R23 capacity plateau; first live consumer is the C-kit harness.

Mapped-page observations only, not retained-byte or allocator correctness proof.
Callers own workload semantics, complete shapes and same-boot quiescent sampling.
"""
import fsd_capacity
import copy
import re
import time

import console_join

SSH_FIELDS = ('slots', 'pool', 'net_sockets', 'net_closing', 'processes',
              'handles', 'pipes', 'cells', 'frames', 'heap_pages_peak')
FSD_FIELDS = ('bound', 'opens', 'draining', 'heap_pages_peak')


# Further readings Confirmed may take to find two consecutive equal ones.
CONFIRM_READINGS = 5
# Readings contradicted by the next quiescent line (C KIT WARM TRANSIENT and the
# like) that one run may absorb. sshd's quiescent line reads the frame count once;
# in the second post-Preview 3 deck's serial 4 of 108 such readings were 5 frames
# high, never two in a row. A high reading costs one transient when it is the first
# of a confirmation and two when it is the confirming one. Replayed over that
# serial, of 1.66 million runs of four confirmations (starts at least 8 readings
# apart) 0.86 per cent saw more than 3 and 0.06 per cent more than 4, so 4 keeps
# that margin; above it fails. By simulation a product whose readings are high
# 20 per cent of the time passes 77 per cent of runs instead of 81 without the
# bound, and at 50 per cent 14 instead of 17 (single readings, the rule before
# confirmation: 61 and 19).
TRANSIENT_BOUND = 4


class BaselineError(RuntimeError):
    pass


def require(ok, message):
    if not ok:
        raise BaselineError(message)


def latest_capacity(text, prefix):
    """Only the newest named line is eligible; never reuse an older good line.

    A record init's console arbiter split is read rejoined (console_join);
    a newest fragment that cannot be rejoined yet leaves it unavailable.
    """
    if prefix == fsd_capacity.PREFIX:
        return fsd_capacity.latest(text)
    lines = console_join.records(text, prefix)
    if not lines or lines[-1] is None:
        return None
    # The newest record after the last newline is still being written: unavailable, never an older one and
    # never a value cut short. Steward decision 20261121T0450 (guest-wait-lines).
    if len(console_join.records(text[:text.rfind('\n') + 1], prefix)) != len(lines):
        return None
    fields = {}
    for token in lines[-1][len(prefix) + 1:].split():
        parts = token.split('=', 1)
        if len(parts) != 2 or parts[0] in fields:
            return None
        key, value = parts
        fields[key] = int(value) if value.isascii() and value.isdigit() and key != 'boot' else value
    return fields


def validate(sample):
    require(isinstance(sample, (tuple, list)) and len(sample) == 2, 'paired SSH/FSD capacity required')
    ssh, fsd = sample
    for data, names in ((ssh, SSH_FIELDS + ('accepted_reclaimed',)),
                        (fsd, FSD_FIELDS + ('settled_releases', 'fs_objects', 'rotated_logs'))):
        require(isinstance(data, dict), 'capacity record unavailable')
        require(isinstance(data.get('boot'), str) and re.fullmatch('[0-9a-f]{32}', data['boot']),
                'capacity boot identity missing or malformed')
        for name in names:
            require(type(data.get(name)) is int and data[name] >= 0, 'capacity field missing or invalid: ' + name)
    require(ssh['boot'] == fsd['boot'], 'SSH/FSD boot identities differ')
    require(all(ssh[x] == 0 for x in ('slots', 'pool', 'net_closing')), 'SSH capacity not quiescent')
    require(all(fsd[x] == 0 for x in ('bound', 'draining')), 'FSD capacity not settled')
    require(fsd['rotated_logs'] <= 2 and fsd['fs_objects'] >= fsd['rotated_logs'], 'invalid rotated log count')
    require(ssh['frames'] >= ssh['heap_pages_peak'] + fsd['heap_pages_peak'], 'negative residual frames')
    return sample


class Confirmed:
    """A group's capacity as two consecutive agreeing quiescent readings.

    `read` returns one quiescent capacity pair; `between` opens one session so
    that the next reading is a new quiescent line, not the same one read twice.
    A reading the next one contradicts is a transient: it is counted, passed to
    `emit` and the later reading is confirmed in turn. More than `bound`
    transients over the whole run, or no agreement within `readings` further
    readings, fails; there is never a last-reading fallback. One instance per
    run: the count is the run's."""
    def __init__(self, read, between, emit, label, bound=TRANSIENT_BOUND, readings=CONFIRM_READINGS):
        self.read, self.between, self.emit, self.label = read, between, emit, label
        self.bound, self.readings = bound, readings
        self.transients = 0

    def __call__(self):
        last = self.read()
        for _ in range(self.readings):
            time.sleep(1)
            self.between()
            now = self.read()
            if fingerprint(now) == fingerprint(last):
                return now
            self.transients += 1
            self.emit({'first': last, 'next': now, 'transients': self.transients, 'bound': self.bound})
            require(self.transients <= self.bound,
                    f'{self.label} TRANSIENT BOUND: {self.transients} readings contradicted by the next quiescent '
                    f'line in this run, above the bound of {self.bound}')
            last = now
        raise BaselineError(f'{self.label} CAPACITY UNSETTLED: no two consecutive quiescent readings agreed '
                            f'within {self.readings} confirmations')


def fingerprint(sample):
    ssh, fsd = validate(sample)
    return tuple(ssh[x] for x in SSH_FIELDS) + tuple(fsd[x] for x in FSD_FIELDS) + (
        fsd['fs_objects'] - fsd['rotated_logs'],)


def split(sample):
    ssh, fsd = validate(sample)
    return {'ssh_heap': ssh['heap_pages_peak'], 'fsd_heap': fsd['heap_pages_peak'],
            'rest': ssh['frames'] - ssh['heap_pages_peak'] - fsd['heap_pages_peak']}


class WarmBaseline:
    """Single establishment attempt per instance/boot; no fallback after failure."""
    def __init__(self, cold, shapes, emit):
        self.cold = copy.deepcopy(validate(cold))
        self.boot = cold[0]['boot']
        self.shapes = tuple(shapes)
        require(bool(self.shapes) and len(set(self.shapes)) == len(self.shapes), 'explicit unique shape inventory required')
        self.emit = emit
        self.attempted = False
        self.baseline = None
        self.last = self.cold

    def same_boot(self, sample):
        validate(sample)
        require(sample[0]['boot'] == self.boot, 'baseline cannot cross boot identity')

    def progressed(self, before, after):
        self.same_boot(after)
        require(after[0]['accepted_reclaimed'] > before[0]['accepted_reclaimed'], 'stale SSH group evidence')
        require(after[1]['settled_releases'] > before[1]['settled_releases'], 'stale FSD group evidence')

    def establish(self, group, sample):
        require(not self.attempted, 'baseline already attempted for this boot')
        self.attempted = True
        previous = self.cold
        for attempt in range(1, 4):
            executed = tuple(group(attempt))
            require(executed == self.shapes, 'rehearsal omitted, reordered or added a workload shape')
            current = copy.deepcopy(sample())
            self.progressed(previous, current)
            self.emit({'phase': 'rehearsal', 'attempt': attempt, 'boot': self.boot,
                       'shapes': executed, 'sample': current})
            if attempt >= 2 and fingerprint(current) == fingerprint(previous):
                self.baseline = self.last = current
                a, b = split(self.cold), split(current)
                delta = {k: b[k] - a[k] for k in a}
                self.emit({'phase': 'baseline', 'boot': self.boot, 'groups': attempt,
                           'cold': self.cold, 'baseline': current, 'cold_to_warm': delta,
                           'owner_report_required': delta['rest'] > 6})
                return current
            previous = current
        raise BaselineError('reusable capacity did not plateau within three complete groups')

    def measured_group(self, current):
        """C-kit has no 64-open shape: no separate FSD allowance is applicable.

        Its existing per-case/exact-repeat checks remain stricter and untouched.
        This adds a boot-cumulative boundary after the complete measured group.
        """
        require(self.baseline is not None, 'no established baseline')
        self.progressed(self.last, current)
        ssh, fsd = current
        base_ssh, base_fsd = self.baseline
        for key in SSH_FIELDS:
            if key not in ('frames', 'heap_pages_peak'):
                require(ssh[key] == base_ssh[key], 'post-warm SSH drift: ' + key)
        for key in FSD_FIELDS:
            require(fsd[key] == base_fsd[key], 'post-warm FSD drift: ' + key)
        require(fsd['fs_objects'] - fsd['rotated_logs'] == base_fsd['fs_objects'] - base_fsd['rotated_logs'],
                'post-warm filesystem object drift')
        require(split(current)['rest'] == split(self.baseline)['rest'], 'post-warm residual drift')
        require(0 <= ssh['frames'] - base_ssh['frames'] <= 5, 'post-warm cumulative frame bound exceeded')
        if self.last is not self.baseline:
            require(fingerprint(current) == fingerprint(self.last), 'repeat measured group did not read flat')
        self.last = copy.deepcopy(current)
        self.emit({'phase': 'measured', 'boot': self.boot, 'sample': current,
                   'frames_from_baseline': ssh['frames'] - base_ssh['frames']})
