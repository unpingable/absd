"""Read the owning literal ABI/catalog bounds for same-source host oracles."""
from pathlib import Path
import re
ROOT = Path(__file__).resolve().parents[1]

def bound(file, name):
    matches = re.findall(r'^pub const '+name+r': usize = ([0-9]+);$', (ROOT/file).read_text(), re.M)
    if len(matches) != 1 or int(matches[0]) <= 0:
        raise ValueError('missing/ambiguous literal source bound: '+name)
    return int(matches[0])

MAX_PROCESS_SLOTS = bound('abi/src/syscall.rs', 'MAX_PROCESS_SLOTS')
MAX_PROCESS_HANDLES = bound('abi/src/syscall.rs', 'MAX_PROCESS_HANDLES')
FILE_SERVER_SLOTS = bound('abi/src/program.rs', 'FILE_SERVER_SLOTS')
HOSTILE_FORK_BOMB_OCCUPANTS = bound('abi/src/program.rs', 'HOSTILE_FORK_BOMB_OCCUPANTS')
HOSTILE_NON_BOMB_KILLS = bound('abi/src/program.rs', 'HOSTILE_NON_BOMB_KILLS')
BOUNDS = ('MAX_PROCESS_SLOTS', 'MAX_PROCESS_HANDLES', 'FILE_SERVER_SLOTS',
          'HOSTILE_FORK_BOMB_OCCUPANTS', 'HOSTILE_NON_BOMB_KILLS')
if __name__ == '__main__':
    import sys
    # No argument keeps the original output: the process-slot capacity.
    name = sys.argv[1] if len(sys.argv) == 2 else 'MAX_PROCESS_SLOTS'
    if len(sys.argv) > 2 or name not in BOUNDS:
        raise SystemExit('usage: kernel_capacities.py [' + '|'.join(BOUNDS) + ']')
    print(globals()[name])
