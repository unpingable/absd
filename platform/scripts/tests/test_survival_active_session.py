#!/usr/bin/env python3
"""Real active_session consumer against delayed retained typed observations."""
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock,patch
from types import SimpleNamespace
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
spec=importlib.util.spec_from_file_location('survival',Path(__file__).resolve().parents[1]/'survival-recovery.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
import sshd_projection
import fsd_capacity
from test_fsd_capacity import CURRENT,BOOT

def event(pid,argv='/bin/sshtest'):
    return f'SSH SESSION CHILD pid={pid} spawn_right=false argv0={argv} fs_slot=1 spares=[2, 3] spawn_source=kernel control=false\n'

class Clock:
    def __init__(self):self.tick=0
    def monotonic(self):self.tick+=1;return self.tick
    def sleep(self,_):pass

class Active(unittest.TestCase):
    def invoke(self,observations,poll=None):
        child=Mock();child.poll.return_value=None;self.child=child
        if isinstance(poll,list):child.poll.side_effect=poll
        else:child.poll.return_value=poll
        client=Mock();client.base.return_value=['ssh','operator@127.0.0.1']
        clock=Clock();frames=iter(observations);last=observations[-1]
        def observe(*_):return '',next(frames,last)
        with patch.object(m,'current_boot',side_effect=observe),patch.object(m.subprocess,'Popen',return_value=child),patch.object(m,'time',clock):
            result=m.active_session(client,'key',object(),0,100)
        return result,child

    def test_delayed_previous_cat_is_not_the_active_sleep_child(self):
        # Retained worker ends with previous cat(pid10), no sleep spawn.
        # The next sleep(pid11) below is a synthetic eventual observation.
        old=event(9,'/bin/logs');cat=old+event(10,'/bin/cat')
        (child,pid),_=self.invoke([old,cat,cat+event(11)])
        self.assertEqual(pid,11)

    def test_no_sleep_record_refuses_despite_other_new_children(self):
        with self.assertRaisesRegex(RuntimeError,'active session child did not start'):
            self.invoke([event(9,'/bin/logs'),event(9,'/bin/logs')+event(10,'/bin/cat')])
        self.child.kill.assert_called_once();self.child.communicate.assert_called_once_with(timeout=30)

    def test_multiple_new_sleep_children_refuse_ambiguous_binding(self):
        with self.assertRaisesRegex(RuntimeError,'ambiguous'):
            self.invoke(['',event(11)+event(12)])
        self.child.kill.assert_called_once();self.child.communicate.assert_called_once_with(timeout=30)

    def test_existing_sleep_is_not_reused(self):
        (child,pid),_=self.invoke([event(4),event(4)+event(11)])
        self.assertEqual(pid,11)

    def test_other_program_with_shared_name_prefix_does_not_bind(self):
        with self.assertRaisesRegex(RuntimeError,'active session child did not start'):
            self.invoke(['',event(11,'/bin/sshtest-other')])

    def test_incomplete_record_cannot_establish_binding(self):
        with self.assertRaisesRegex(RuntimeError,'active session child did not start'):
            self.invoke(['',event(11).replace(' control=false\n','')])

    def test_exited_client_is_reaped_and_refused(self):
        with self.assertRaisesRegex(RuntimeError,'active session ended'):
            self.invoke(['',event(11)],poll=0)
        self.child.kill.assert_not_called();self.child.communicate.assert_called_once_with(timeout=30)

    def test_client_exit_during_successful_observation_is_refused(self):
        with self.assertRaisesRegex(RuntimeError,'active session ended'):
            self.invoke(['',event(11)],poll=[None,0,0])
        self.child.communicate.assert_called_once_with(timeout=30)

class BootViews(unittest.TestCase):
    def running(self,text):
        matrix=SimpleNamespace(t=SimpleNamespace(serial=lambda:text))
        return sshd_projection.running_boot(matrix)

    def test_running_boot_survives_current_counter_fragment(self):
        for tail in ['FSD CAPACITY boot='+BOOT+' opens=0 [console partial]\n',
                     'FSD CAPACITY boot='+BOOT+' opens=0']:
            with self.subTest(tail=tail):
                serial=CURRENT+'\n'+tail
                self.assertIsNone(fsd_capacity.latest(serial))
                self.assertEqual(self.running(serial),BOOT)

    def test_running_boot_refuses_bad_complete_or_contradictory_boot(self):
        for text in [CURRENT+'\nFSD CAPACITY bad=true\n',
                     CURRENT+'\n'+CURRENT.replace(BOOT,'cd'*16)+'\n','']:
            self.assertIsNone(self.running(text))

    def test_running_boot_does_not_fall_back_across_guest_reset(self):
        self.assertIsNone(self.running('ABSD KERNEL BOOT\n'+CURRENT+'\nABSD KERNEL BOOT\n'))
        self.assertEqual(self.running('ABSD KERNEL BOOT\n'+CURRENT+'\nABSD KERNEL BOOT\n'+CURRENT.replace(BOOT,'cd'*16)+'\n'),'cd'*16)

    def test_survival_ready_uses_boot_identity_under_counter_fragment(self):
        serial='FSD READY channels=1\n'+CURRENT+'\nFSD CAPACITY boot='+BOOT+' opens=0 [console partial]\n'
        worker='SERVED CAPACITY boot='+BOOT+' slots=0\nSSH LISTENING port=22 authorized_keys=1 preauth_per_source=2\n'
        target=SimpleNamespace(proc=SimpleNamespace(pid=100,poll=lambda:None),serial=object())
        with patch.object(m,'boot_parts',return_value=[(serial,worker)]),patch.object(m,'time',Clock()),patch.object(m,'wait_rx_setup')as setup:
            self.assertEqual(m.ready(target,0,100)[0],BOOT)
            setup.assert_called_once()

if __name__=='__main__':unittest.main()
