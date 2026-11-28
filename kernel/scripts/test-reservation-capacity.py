#!/usr/bin/env python3
"""Exercise the actual reservation verdict with captured producer-shaped records.

The external-output digest subprocess is outside this focused predicate test.
"""
from pathlib import Path
import contextlib
import io
import runpy
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from kernel_capacities import MAX_PROCESS_SLOTS

namespace = runpy.run_path(str(Path(__file__).with_name('frame-reservation-experiment.py')))
check = namespace['check']
check.__globals__['run'] = lambda *args, **kw: None

with tempfile.TemporaryDirectory() as temporary:
    log = Path(temporary) / 'baseline.log'
    def accepts(occupied):
        output = (f'SLOT PRESSURE OK occupied={occupied} fillers=1 refusal=-11 '
                  'existing_commitments_preconstructed=true\n'
                  'B EXHAUSTED pages=1 refusal=-12 retries=3 competing_admit=-38\n'
                  'B REEXHAUSTED exact_return=true\n'
                  'A REFUSED -12\nRESERVATION RESULT protected=false\n').encode()
        log.write_bytes(b'EXTERNAL status=0 frames=0 processes=0 cells=0 pipes=0\n'
                        b'EXTERNAL WORKLOAD OK\nABSD BOOT OK\n'
                        b'EXTERNAL OUTPUT CHUNK offset=0000000000000000 data='
                        + output.hex().encode() + b'\n')
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                check(log, 'baseline')
        except AssertionError:
            return False
        return True

    assert accepts(MAX_PROCESS_SLOTS), 'actual source capacity must pass'
    for wrong in (16, MAX_PROCESS_SLOTS - 1, MAX_PROCESS_SLOTS + 1):
        assert not accepts(wrong), f'wrong occupancy {wrong} accepted'
print('reservation actual verdict: source capacity accepted; stale/under/over rejected')
