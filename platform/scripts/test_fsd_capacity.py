#!/usr/bin/env python3
"""Shared CAPACITY contract and newest-record refusal controls."""
import pathlib
import sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import unittest
import importlib.util
from types import SimpleNamespace
from unittest.mock import patch
import os
import fsd_capacity as cap
import warm_baseline
import console_join

BOOT = "ab" * 16
OLD = f"FSD CAPACITY boot={BOOT} settled_releases=4 fs_objects=1 rotated_logs=0 bound=0 opens=0 draining=0 heap_pages_peak=254"
CURRENT = OLD + " logger_opens=0 heap_free_pages=8"

class CapacityTests(unittest.TestCase):
    def test_old_capture_and_optional_unknown(self):
        self.assertIsNone(cap.parse(OLD)["heap_free_pages"])
        self.assertEqual(cap.parse(CURRENT)["heap_free_pages"], 8)
        self.assertEqual(cap.parse(CURRENT + " future=ready")["future"], "ready")

    def test_reordered(self):
        text = "FSD CAPACITY " + " ".join(reversed(CURRENT.split()[2:]))
        self.assertEqual(cap.parse(text), cap.parse(CURRENT))
        # The emitter terminates every record; an unterminated one is still being written (unavailable).
        self.assertEqual(warm_baseline.latest_capacity(text + "\n", cap.PREFIX), cap.parse(CURRENT))

    def test_unterminated_newest_cut_mid_number_is_unavailable(self):
        # A live log that stops inside heap_free_pages (or heap_pages_peak), with no partial marker: the newest
        # record is unavailable, not the older one and not the value cut short.
        full = CURRENT.replace("heap_free_pages=8", "heap_free_pages=88")
        cut = full.index("heap_free_pages=8") + len("heap_free_pages=8")  # "...=8" of 88: valid, too small
        live = CURRENT.replace("=8", "=7") + "\n" + full[:cut]
        self.assertTrue(cap.valid(full[:cut]))  # the cut line alone would parse
        self.assertIsNone(cap.latest(live))
        self.assertIsNone(warm_baseline.latest_capacity(live, cap.PREFIX))
        self.assertEqual(cap.latest(live + full[cut:] + "\n"), cap.parse(full))

    def test_bad_newest_never_falls_back(self):
        bad = ["FSD CAPACITY", "FSD CAPACITY\tbroken", CURRENT.replace(" bound=0", ""), CURRENT + " bound=0",
               CURRENT.replace("opens=0", "opens=oops", 1), CURRENT + " broken",
               CURRENT + " extra=a extra=b", CURRENT + " empty=", CURRENT + " future=a=b",
               CURRENT.replace("boot=" + BOOT, "boot=0"),
               CURRENT.replace("bound=0", "bound=-1"),
               CURRENT.replace("bound=0", "bound=١")]
        for line in bad:
            with self.subTest(line=line):
                with self.assertRaises(ValueError): cap.parse(line)
                self.assertIsNone(cap.latest(CURRENT + "\n" + line + "\n"))
                self.assertIsNone(cap.latest_line(CURRENT + "\n" + line + "\n"))

    def test_split_reorder_and_future_field(self):
        text = "FSD CAPACITY " + " ".join(reversed(CURRENT.split()[2:])) + " future=ready"
        split = text[:40] + console_join.PARTIAL + "\n" + text[40:] + "\n"
        self.assertEqual(cap.latest(split), cap.parse(text))

    def test_trailing_cuts_and_blank_lines_require_a_complete_current_record(self):
        full=f"FSD CAPACITY boot={BOOT} settled_releases=3 fs_objects=1 rotated_logs=0 bound=0 opens=1 logger_opens=0 draining=0 heap_pages_peak=120 heap_free_pages=5"
        cuts=[full.index('heap_pages_peak=12')+len('heap_pages_peak=12'),full.index(' heap_free_pages')]
        for cut in cuts:
            with self.subTest(cut=cut):
                live=full[:cut]+console_join.PARTIAL+'\n'+"EXTERNAL OUTPUT CHUNK offset=0 data=00\n\nOTHER\n"
                self.assertIsNone(cap.latest(live))
                with self.assertRaises(ValueError):cap.boot_identity(live)
                complete=live+full[cut:]+'\n'
                self.assertEqual(cap.latest(complete),cap.parse(full))
                self.assertEqual(cap.boot_identity(complete),BOOT)

    def test_nonempty_tail_without_optional_emitter_fields_is_not_complete(self):
        full=CURRENT.replace('heap_pages_peak=254','heap_pages_peak=120')
        cut=full.index('heap_pages_peak=12')+len('heap_pages_peak=12')
        # The nonempty numeric line would complete every REQUIRED field,
        # but both counters emitted later in this reordered record are absent.
        live=full[:cut]+console_join.PARTIAL+'\n0\n'
        self.assertIsNone(cap.latest(live))
        with self.assertRaises(ValueError):cap.boot_identity(live)
        self.assertEqual(cap.latest(live+full[cut:]+'\n'),cap.parse(full))

    def test_captured_vectors(self):
        for name in ("console-split-ckit.serial", "console-split-survival.serial"):
            text = (pathlib.Path(__file__).parent / "fixtures" / name).read_text()
            self.assertIsNotNone(cap.latest(text))

def load(name):
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'), pathlib.Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class ConsumerTests(unittest.TestCase):
    def test_cports_census_uses_same_validated_sample(self):
        cm = load('cports-matrix')
        m = cm.CportsMatrix.__new__(cm.CportsMatrix)
        m.t = SimpleNamespace(serial=lambda: CURRENT + " future=ready\n")
        with patch.object(cm.ck.KitMatrix, 'census', return_value={}), patch.dict(os.environ, ABSD_CPORTS_DIAG_REPEAT_ROUNDS='10'):
            self.assertEqual(m.census(), dict(fsd=254, fsd_opens=0, fsd_draining=0, fsd_free=8, settled=4))
            self.assertEqual(m.fsd_capacity(), (0, 0, 254))
            self.assertEqual(m.fsd_peak(), 254)
            m.t.serial = lambda: CURRENT + "\n" + CURRENT + " bound=0\n"
            self.assertEqual(m.census(), dict.fromkeys(('fsd', 'fsd_opens', 'fsd_draining', 'fsd_free', 'settled')))
            self.assertEqual(m.fsd_capacity(), (None, None, None))
            self.assertIsNone(m.fsd_peak())

    def test_contain_quiescent_capacity(self):
        cm = load('contain-matrix')
        m = cm.Boot.__new__(cm.Boot)
        ssh = (f'SERVED CAPACITY boot={BOOT} accepted_reclaimed=4 slots=0 pool=0 net_sockets=4 net_closing=0 '
               'processes=3 handles=58 pipes=24 cells=1 frames=635 heap_pages_peak=254 link=down\n')
        m.worker = lambda: ssh
        m.serial = lambda: CURRENT + " future=ready\n"
        self.assertEqual(m.quiescent_capacity(4, 4)[1]['heap_pages_peak'], 254)
        m.serial = lambda: CURRENT + "\n" + CURRENT + " bound=0\n"
        with patch.object(cm.time, 'monotonic', side_effect=[0, 0, 2]), patch.object(cm.time, 'sleep'):
            with self.assertRaises(cm.CaseFailed): m.quiescent_capacity(4, 4, timeout=1)

    def test_boot_readers_accept_reorder_and_refuse_newest_bad(self):
        projection = load('sshd_projection')
        backpressure = load('ssh_backpressure')
        text = 'FSD CAPACITY ' + ' '.join(reversed(CURRENT.split()[2:])) + ' future=ready\n'
        t = SimpleNamespace(serial=lambda: text)
        self.assertEqual(projection.running_boot(SimpleNamespace(t=t)), BOOT)
        self.assertEqual(backpressure.current_boot(t), BOOT)
        text += CURRENT + ' bound=0\n'
        self.assertIsNone(projection.running_boot(SimpleNamespace(t=t)))
        with self.assertRaises(backpressure.records.Unwitnessed): backpressure.current_boot(t)

    def test_actual_agent_worker_receipt_retains_raw_malformed_sample(self):
        module=load('agent-job');runner=module.JobRunner.__new__(module.JobRunner)
        runner.worker='fixture';runner.boot_sweep=[];runner.t=SimpleNamespace(worker=lambda:'')
        runner.q=SimpleNamespace(missing_release=[])
        child=dict(argv0='/bin/absd-sh',spawn_right='true',control='true',fs_slot='7',pid='1')
        session=dict(child=child,child_line='fixture',conn='1',k=1,pos=0)
        end=dict(exit=0,exited_lines=[],release='released',session_end=[])
        bad=CURRENT+' future=a=b';text=CURRENT+'\n'+bad+'\n';receipt=dict(failures=[],trusted={})
        observed=runner.trusted_worker(SimpleNamespace(name='fixture'),session,end,'',text,receipt)
        self.assertEqual(observed['fsd_capacity'],[CURRENT,None])
        self.assertEqual(observed['fsd_capacity_raw'],[CURRENT,bad])
        self.assertEqual(receipt['trusted']['fsd_capacity_raw'][-1],bad)

    def test_actual_agent_job_end_receipt_retains_raw_unresolved_sample(self):
        module=load('agent-job');rows=[];raw=CURRENT[:70]+console_join.PARTIAL
        cap=dict.fromkeys((*module.REUSABLE,*module.REPORTED,'accepted_reclaimed'),0);cap['boot']=BOOT
        serial_reads=[]
        def serial():
            serial_reads.append(True)
            return raw+'\n' if len(serial_reads)==1 else CURRENT+'\n'
        transport=SimpleNamespace(worker=lambda:'',serial=serial,snapshot=lambda:{})
        queue=SimpleNamespace(sessions=0,missing_release=[],foreign=lambda path:False,attributed=set())
        lead=SimpleNamespace(q=queue,t=transport,base=cap,settle_timeout=1,step=.01,start_snap={},record=rows.append,out=lambda text:None)
        with patch.object(module.ae,'wait_for',return_value=cap):module.end_workers(lead,[])
        self.assertIsNone(rows[0]['job_end']['fsd_capacity'])
        self.assertEqual(rows[0]['job_end']['fsd_capacity_raw'],raw)

    def test_endurance_does_not_hide_bad_newest(self):
        endurance = load('u1-endurance')
        run = endurance.Run.__new__(endurance.Run)
        text = CURRENT + '\n'
        run.console = lambda: (text.encode(), text)
        self.assertEqual(run.console_facts()['fsd_census']['heap_pages_peak'], 254)
        text += CURRENT + ' bound=0\n'
        self.assertIsNone(run.console_facts()['fsd_census'])


if __name__ == "__main__": unittest.main()
