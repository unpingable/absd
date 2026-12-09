"""Exercise the live logs consumer with bounded SSH/projection fixtures."""
from pathlib import Path
import importlib.util
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('operator_tail_matrix', ROOT / 'scripts/operator-matrix.py')
operator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(operator)
STAMP = b'2026-11-15T17:31:17Z sshd: '
LINES = [STAMP + b'conn 13: user "operator"\n',
         STAMP + b'conn 13: authenticated\n',
         STAMP + b'SSH SESSION CHILD pid=17 spawn_right=false argv0=/bin/tail fs_slot=7 spares=[] spawn_source=kernel control=false\n']
TAIL = b''.join(LINES)
CHILDLESS = STAMP + b'conn 13: exec "tail -n 2 /var/log/sshd"\n' + STAMP + b'conn 13: other record\n'
BOOT = '0' * 32
FSD = (f'2026-11-15T17:31:17Z fsd: started: boot {BOOT}, uptime 0 ms\n'
       '2026-11-15T17:31:17Z fsd: FSD BIND slot=1\n'
       '2026-11-15T17:31:17Z fsd: FSD READY\n').encode()


class OperatorTailLog(unittest.TestCase):
    def exercise(self, tail=TAIL, snapshot=None, tail_rc=0, snapshot_rc=0, rotated=None, rotated_rc=0):
        if snapshot is None:
            snapshot = STAMP + b'older record\n' + TAIL + STAMP + b'later cat child\n'
        matrix = operator.OperatorMatrix.__new__(operator.OperatorMatrix)
        reads = []

        def projection_barrier(targets, *, refresh=False):
            self.assertTrue(refresh)
            return 1

        matrix.projection_barrier = projection_barrier

        def ssh(command, **kwargs):
            reads.append(command)
            if command == 'ls /var/log':
                return 0, b' '.join(operator.VAR_LOG), b''
            if command == 'cat /var/log/network-status':
                return 0, b' ' * 512, b''
            if command == 'cat /var/log/fsd':
                return 0, FSD, b''
            if command == 'cat /var/log/sshd':
                return (snapshot_rc if 'tail -n 2 /var/log/sshd' in reads else 0), snapshot, b''
            if command == 'cat /var/log/sshd.0':
                return (1, b'', b'cat: /var/log/sshd.0: not found\n') if rotated is None else (rotated_rc, rotated, b'')
            if command.startswith(('echo forged', 'rm /var/log', 'cp /etc/sshd')):
                return 1, b'', b'read-only'
            raise AssertionError(command)

        def projection_read(command, deadline):
            if command == 'tail -n 2 /var/log/sshd':
                reads.append(command)
                return tail_rc, tail, b''
            return ssh(command)

        def check(name, ok, detail=''):
            if not ok:
                raise AssertionError(name)

        matrix.ssh = ssh
        matrix.projection_read = projection_read
        matrix.check = check
        matrix.logs([BOOT])
        tail_index = reads.index('tail -n 2 /var/log/sshd')
        self.assertIn('cat /var/log/sshd', reads[tail_index + 1:])

    def test_concurrent_append_retained_failure_shape(self):
        self.exercise()

    def test_exact_two_lines(self):
        self.exercise(tail=b''.join(LINES[:2]))

    def test_rotation_between_tail_and_snapshot(self):
        # merge74 deck r5 shape: the run ends at the tail's own SESSION CHILD, then
        # the tail's teardown, then global RECLAIMED/CAPACITY, then rotation.
        own_end = (STAMP + b'conn 13: exec "tail -n 2 /var/log/sshd"\n'
                   + STAMP + b'conn 13: session child exited: Code(0)\n'
                   + STAMP + b'SSH FS RELEASE slot=7 spares=[] closed=0\n'
                   + STAMP + b'conn 13: end: connection closed (defunct)\n'
                   + STAMP + b'SSH SESSION RECLAIMED children_started=13 reclaim_ms=0\n'
                   + STAMP + b'SERVED CAPACITY boot=0 accepted_reclaimed=13\n')
        fresh = STAMP + b'conn 14: from 10.0.2.2:1\n' + STAMP + b'later cat child\n'
        self.exercise(snapshot=fresh, rotated=STAMP + b'older record\n' + TAIL + own_end)

    def test_rotation_inside_the_tail_connections_own_records(self):
        # Second post-Preview 3 deck shape: tail read `user`, `authenticated`; the
        # bound fell after its `session child exited`, so sshd.0 ends there and the
        # new file starts with the rest of the same teardown.
        child_exec = LINES[2] + STAMP + b'conn 13: exec "tail -n 2 /var/log/sshd"\n'
        exited = STAMP + b'conn 13: session child exited: Code(0)\n'
        release = STAMP + b'SSH FS RELEASE slot=7 spares=[] closed=0\n'
        end = STAMP + b'conn 13: end: connection closed (defunct)\n'
        after = (STAMP + b'SSH SESSION RECLAIMED children_started=13 reclaim_ms=2\n'
                 + STAMP + b'SERVED CAPACITY boot=0 accepted_reclaimed=13\n'
                 + STAMP + b'conn 14: from 10.0.2.2:1\n')
        run = b''.join(LINES[:2])
        older = STAMP + b'older record\n'
        records = [child_exec, exited, release, end]
        for cut in range(len(records) + 1):
            with self.subTest(cut=cut):
                self.exercise(tail=run, rotated=older + run + b''.join(records[:cut]),
                              snapshot=b''.join(records[cut:]) + after)
        self.exercise(rotated=older + TAIL + child_exec[len(LINES[2]):] + exited, snapshot=release + end + after)
        other = STAMP + b'SSH FS RELEASE slot=3 spares=[] closed=0\n'
        cases = {
            'other_record_before_own_end_in_new_file': dict(snapshot=other + release + end + after),
            'no_own_end_in_new_file': dict(snapshot=release + after),
            'new_file_starts_after_another_connection': dict(snapshot=after + release + end),
            'failed_rotated_read': dict(snapshot=release + end + after, rotated_rc=1),
        }
        for label, kwargs in cases.items():
            with self.subTest(label=label):
                with self.assertRaisesRegex(AssertionError, "tail reads the end of sshd's log"):
                    self.exercise(tail=run, rotated=older + run + child_exec + exited, **kwargs)

    def test_one_line_tail_of_a_just_rotated_log(self):
        first = STAMP + b'conn 13: authenticated\n'
        own = (LINES[2] + STAMP + b'conn 13: exec "tail -n 2 /var/log/sshd"\n'
               + STAMP + b'conn 13: session child exited: Code(0)\n'
               + STAMP + b'conn 13: end: connection closed (defunct)\n')
        later = STAMP + b'conn 14: from 10.0.2.2:1\n'
        old = STAMP + b'older record\n' + LINES[0]
        self.exercise(tail=first, snapshot=first + own + later, rotated=old)
        cases = {
            'no_rotation': dict(snapshot=first + own + later),
            'failed_rotated_read': dict(snapshot=first + own + later, rotated=old, rotated_rc=1),
            'not_the_first_line': dict(snapshot=LINES[0] + first + own + later, rotated=old),
            'another_record_before_own_end': dict(snapshot=first + later + own, rotated=old),
            'no_own_end': dict(snapshot=first + own[:-len(STAMP + b'conn 13: end: connection closed (defunct)\n')] + later,
                               rotated=old),
            'line_without_connection': dict(tail=STAMP + b'SERVED CAPACITY boot=0 accepted_reclaimed=12\n',
                                            snapshot=STAMP + b'SERVED CAPACITY boot=0 accepted_reclaimed=12\n' + own,
                                            rotated=old),
        }
        for label, kwargs in cases.items():
            with self.subTest(label=label):
                with self.assertRaisesRegex(AssertionError, "tail reads the end of sshd's log"):
                    self.exercise(**{'tail': first, **kwargs})

    def test_rotated_run_must_be_the_end_of_sshd0(self):
        fresh = STAMP + b'conn 14: from 10.0.2.2:1\n'
        end13 = STAMP + b'conn 13: end: connection closed (defunct)\n'
        other = (STAMP + b'SSH SESSION END pid=9 sent=0 exited=true forced=false ms=1 read=0\n'
                 + STAMP + b'SSH SESSION RECLAIMED children_started=12 reclaim_ms=0\n'
                 + STAMP + b'SERVED CAPACITY boot=0 accepted_reclaimed=12\n')
        cases = {
            'stale_end': dict(rotated=STAMP + b'older record\n' + TAIL + STAMP + b'conn 12: from 10.0.2.2:2\n' + end13),
            'other_connection_lifecycle_and_capacity': dict(rotated=STAMP + b'older record\n' + TAIL + other),
            'other_records_before_own_end': dict(rotated=STAMP + b'older record\n' + TAIL + other + end13),
            'other_fs_release': dict(rotated=STAMP + b'older record\n' + TAIL
                                     + STAMP + b'SSH FS RELEASE slot=3 spares=[] closed=0\n' + end13),
            'capacity_without_own_end': dict(rotated=STAMP + b'older record\n' + TAIL
                                             + STAMP + b'SERVED CAPACITY boot=0 accepted_reclaimed=13\n'),
            'childless_run_own_suffix': dict(tail=CHILDLESS, rotated=STAMP + b'older record\n' + CHILDLESS
                                             + STAMP + b'conn 13: session child exited: Code(0)\n' + end13),
            'own_non_teardown_suffix': dict(rotated=STAMP + b'older record\n' + TAIL + STAMP + b'conn 13: later record\n' + end13),
            'absent': dict(rotated=STAMP + b'older record\n'),
            'failed_rotated_read': dict(rotated=STAMP + b'older record\n' + TAIL + end13, rotated_rc=1),
            'no_rotation': dict(rotated=None),
        }
        for label, kwargs in cases.items():
            with self.subTest(label=label):
                with self.assertRaisesRegex(AssertionError, "tail reads the end of sshd's log"):
                    self.exercise(snapshot=fresh, **kwargs)

    def test_child_in_run_must_be_the_tails(self):
        # A run that holds a SESSION CHILD must hold the tail's child, followed by
        # the connection's own tail exec; another session's child and exec, or a
        # tail of another file, ending sshd.0 (or split by the bound) is refused.
        older = STAMP + b'older record\n'
        cat_child = STAMP + b'SSH SESSION CHILD pid=9 spawn_right=false argv0=/bin/cat fs_slot=3 spares=[] control=false\n'
        tail_child = STAMP + b'SSH SESSION CHILD pid=9 spawn_right=false argv0=/bin/tail fs_slot=3 spares=[] control=false\n'
        teardown = [STAMP + b'conn 12: session child exited: Code(0)\n',
                    STAMP + b'SSH FS RELEASE slot=3 spares=[] closed=0\n',
                    STAMP + b'SSH SESSION END pid=9 sent=0 exited=true forced=false ms=1 read=0\n',
                    STAMP + b'conn 12: end: connection closed (defunct)\n']
        fresh = STAMP + b'conn 13: from 10.0.2.2:1\n'
        runs = {
            'other_command': cat_child + STAMP + b'conn 12: exec "/bin/cat"\n',
            'tail_of_another_file': tail_child + STAMP + b'conn 12: exec "tail -n 2 /var/log/sshd.0"\n',
            'tail_child_other_exec': tail_child + STAMP + b'conn 12: exec "ls /"\n',
        }
        for label, run in runs.items():
            for cut in (len(teardown), 1):
                with self.subTest(label=label, cut=cut):
                    with self.assertRaisesRegex(AssertionError, "tail reads the end of sshd's log"):
                        self.exercise(tail=run, rotated=older + run + b''.join(teardown[:cut]),
                                      snapshot=b''.join(teardown[cut:]) + fresh)
        # The honest shapes stay accepted: the tail's child with its exec in the
        # run, or its exec directly after the run.
        own = tail_child + STAMP + b'conn 12: exec "tail -n 2 /var/log/sshd"\n'
        for cut in (len(teardown), 1):
            with self.subTest(label='own', cut=cut):
                self.exercise(tail=own, rotated=older + own + b''.join(teardown[:cut]),
                              snapshot=b''.join(teardown[cut:]) + fresh)
        auth = STAMP + b'conn 12: authenticated\n' + tail_child
        self.exercise(tail=auth, rotated=older + auth + STAMP + b'conn 12: exec "tail -n 2 /var/log/sshd"\n'
                      + b''.join(teardown), snapshot=fresh)
        with self.assertRaisesRegex(AssertionError, "tail reads the end of sshd's log"):
            self.exercise(tail=auth, rotated=older + auth + b''.join(teardown), snapshot=fresh)

    def test_rejects_invalid_tail_or_failed_read(self):
        wrong = STAMP + b'conn 99: unrelated\n' + STAMP + b'other\n'
        cases = {
            'empty': dict(tail=b''),
            'one_line': dict(tail=LINES[0]),
            'unterminated': dict(tail=TAIL[:-1]),
            'unstamped_final': dict(tail=TAIL + b'garbage\n'),
            'wrong_lines': dict(tail=wrong),
            'non_contiguous': dict(tail=LINES[0] + LINES[2]),
            'failed_tail': dict(tail_rc=1),
            'failed_snapshot': dict(snapshot_rc=1),
        }
        for label, kwargs in cases.items():
            with self.subTest(label=label):
                with self.assertRaisesRegex(AssertionError, "tail reads the end of sshd's log"):
                    self.exercise(**kwargs)


if __name__ == '__main__':
    unittest.main()
