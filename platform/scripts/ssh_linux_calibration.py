"""Finite real-host calibration of the existing SSH Linux observers."""
import json
import os
from pathlib import Path
import selectors
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace

# The leader keeps the writer unreaped until the controller has observed its
# zombie state. Only these two occurrence-owned processes participate.
WORKER = r'''
import subprocess,sys,json
writer=None
try:
 print('ready',flush=True)
 for command in sys.stdin:
  command=command.strip()
  if command=='spawn':
   writer=subprocess.Popen(['head','-c','131072','/dev/zero'],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
   print(writer.pid,flush=True)
  elif command=='drain':
   data=writer.stdout.read();error=writer.stderr.read()
   print(json.dumps([len(data),len(error)]),flush=True)
  elif command=='reap':
   print(writer.wait(timeout=3),flush=True)
  elif command=='quit':break
finally:
 if writer is not None:
  try:writer.communicate(timeout=3)
  except subprocess.TimeoutExpired:
   writer.terminate();writer.communicate(timeout=3)
'''


def calibrate(target_class, work):
    """Call the real helpers on baseline, live, blocked, zombie and reaped data."""
    def need(ok, detail):
        if not ok:
            raise ValueError('Linux oracle calibration: ' + detail)

    with tempfile.TemporaryDirectory(prefix='ssh-oracle-calibration-', dir=work) as directory:
        leader = subprocess.Popen([sys.executable, '-u', '-I', '-c', WORKER],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True, start_new_session=True)
        try:
            def answer(command=None):
                if command is not None:
                    leader.stdin.write(command + '\n'); leader.stdin.flush()
                with selectors.DefaultSelector() as selector:
                    selector.register(leader.stdout, selectors.EVENT_READ)
                    need(bool(selector.select(3)), 'fixture acknowledgement deadline')
                line = leader.stdout.readline()
                need(bool(line), 'fixture ended before acknowledgement')
                return line.strip()

            need(answer() == 'ready', 'fixture readiness')
            target = target_class.__new__(target_class)
            target.proc = leader
            phases = []

            def census(name, live, children, zombie):
                rows = target.session_snapshot()
                need(sum(not row[3].startswith('Z') for row in rows.values()) == live, name + ' live snapshot')
                need(sum(row[3].startswith('Z') for row in rows.values()) == zombie, name + ' zombie snapshot')
                need(target.all_images() == live, name + ' live count')
                need(target.session_census() == children, name + ' child count')
                phases.append(name)
                return rows

            census('baseline', 1, 0, 0)
            need(target.backpressure_children() == {}, 'empty direct-child discovery')
            writer = int(answer('spawn'))
            census('live-child', 2, 1, 0)
            need(target.backpressure_children() == {str(writer): str(leader.pid)}, 'known direct-child discovery')
            observation = SimpleNamespace(work=Path(directory))
            deadline = time.monotonic() + 3
            while not target.output_blocked(observation, str(writer), 'calibration', 3):
                need(time.monotonic() < deadline, 'known writer not recognized as pipe-write wait')
                time.sleep(.01)
            witness = (Path(directory) / 'blocked-calibration.txt').read_text()
            channel = witness.splitlines()[-1].strip()
            need(channel in ('pipe_write', 'anon_pipe_write'), 'write-wait vocabulary')
            checks = []
            memory = SimpleNamespace(check=lambda label, ok, detail='': checks.append((label, ok, detail)))
            target.check_memory_bound(memory)
            need(len(checks) == 1 and checks[0][1], 'known fixture memory observation')
            need(json.loads(answer('drain')) == [131072, 0], 'complete known output drain')
            deadline = time.monotonic() + 3
            while not target.session_snapshot().get(writer, (0, 0, 0, ''))[3].startswith('Z'):
                need(time.monotonic() < deadline, 'drained writer zombie not witnessed')
                time.sleep(.01)
            census('zombie', 1, 1, 1)
            need(answer('reap') == '0', 'known writer exit')
            census('reaped', 1, 0, 0)
            need(target.backpressure_children() == {}, 'reaped child absent')
            need(not target.output_blocked(observation, str(writer), 'cleared', 3), 'reaped writer not blocked')
            return {'disposition': 'PASS', 'host': os.uname().nodename,
                    'kernel': os.uname().release, 'wchan': channel, 'census': phases,
                    'helpers': ['session_snapshot', 'output_blocked', 'backpressure_children', 'memory-high-water']}
        finally:
            # The worker drains and reaps only its own writer even on a refused
            # calibration. No listener or product cell has been started.
            try:
                _out, error = leader.communicate('quit\n', timeout=8)
            except subprocess.TimeoutExpired as timeout:
                leader.kill()
                leader.communicate(timeout=3)
                raise ValueError('Linux calibration fixture cleanup deadline') from timeout
            if leader.returncode != 0:
                raise ValueError('Linux calibration fixture cleanup failed: ' + error[-300:])
