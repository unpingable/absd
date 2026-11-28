#!/usr/bin/env python3
"""Run each ABI scenario in a fresh host process; binary built separately."""
import subprocess
import sys
cases = ('exit7', 'fault', 'killed', 'ignored', 'account0', 'closing',
         'begin-refusal', 'start-refusal', 'failed-intent', 'failed-wait',
         'finish-refusal', 'wait-refusal', 'capture', 'eof-before-exit',
         'exit-before-eof', 'limit', 'over-limit', 'nul', 'read-error', 'close-error',
         'empty', 'no-eof', 'unexpected-outcome', 'stdio-inherit')
failed = []
for case in cases:
    try:
        # A fixed, small environment: the unit refuses one past the runtime's
        # bounds (32 entries) before any runtime call.
        result = subprocess.run([sys.argv[1], case], timeout=10,
                                env={'PATH': '/usr/bin:/bin', 'ASAN_OPTIONS': 'detect_leaks=1'})
        if result.returncode:
            failed.append(case)
    except subprocess.TimeoutExpired:
        failed.append(case)
        print(f'{case} TIMEOUT', flush=True)
print(f'{len(cases)-len(failed)}/{len(cases)} scenarios passed', flush=True)
if failed:
    print('FAILED: ' + ', '.join(failed), flush=True)
sys.exit(bool(failed))
