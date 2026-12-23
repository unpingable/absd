#!/usr/bin/env python3
"""Configuration generation host consumers and interrupted offline plans."""
from pathlib import Path
import importlib.util
import struct
import json
import subprocess
import base64
import sys
import unittest
from unittest import mock
from contextlib import nullcontext
import tempfile

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'scripts'))
import absd_try
import config_generation as cfg

def selector(revision=2,good=2,previous=1,pending=0,next_id=3):
    return cfg.State(revision,good,previous,pending,next_id).encode()

def files():
    out={'/etc/network.conf':b'address 10.0.2.15\nnetmask 255.255.255.0\n', '/etc/sshd.conf':b'port 22\n'}
    for generation,address,port in [(1,'10.0.2.16',2201),(2,'10.0.2.17',2202)]:
        prefix=f'/absd/config/g{generation:016x}'
        out.update({prefix+'/network.conf':f'address {address}\nnetmask 255.255.255.0\n'.encode(),prefix+'/sshd.conf':f'port {port}\n'.encode(),prefix+'/authorized_keys':b'public-only\n',prefix+'/hostname':b'absd\n'})
    out['/absd/config/selector']=selector()
    out['/absd/selected']=cfg.rr.selected_bytes('dev',True)
    return out

class DeclarationParity(unittest.TestCase):
    def test_actual_rust_declaration_matches_python_paths_names_and_file_bound(self):
        with tempfile.TemporaryDirectory(prefix="config-declaration-") as directory:
            path=Path(directory)
            source=path/'declaration.rs'
            source.write_text('#[allow(dead_code)]\n#[path='+json.dumps(str(ROOT/'fsd/src/config_components.rs'))+'] mod declaration;\nfn main(){for c in declaration::COMPONENTS {println!("{}\\t{}",String::from_utf8_lossy(c.logical),c.filename);}println!("{}",declaration::MAX_FILE);}')
            subprocess.run(['rustc','--edition=2024',str(source),'-o',str(path/'declaration')],check=True)
            lines=subprocess.check_output([str(path/'declaration')],text=True).splitlines()
            rows=[line.split('\t') for line in lines[:-1]]
            self.assertEqual(tuple(row[0] for row in rows),cfg.PATHS)
            self.assertEqual(tuple(row[1] for row in rows),cfg.NAMES)
            self.assertEqual(int(lines[-1]),cfg.MAX_FILE)

class Endpoint(unittest.TestCase):
    def test_actual_boot_endpoint_resolves_confirmed_generation_instead_of_legacy_etc(self):
        self.assertEqual(absd_try.endpoint(files()),('10.0.2.17','2202'))

class LegacyEnrollment(unittest.TestCase):
    def test_actual_enroll_refuses_managed_profile_before_state_or_writer(self):
        with tempfile.TemporaryDirectory() as directory:
            key=Path(directory)/'candidate.pub';key.write_bytes(b'public fixture')
            with mock.patch.object(absd_try,'load_manifest',return_value={}), mock.patch.object(absd_try,'key_lines',return_value=[b'key']), mock.patch.object(absd_try,'machine_lock',return_value=nullcontext()), mock.patch.object(absd_try,'recovery_boundary',return_value=nullcontext()), mock.patch.object(absd_try,'read_tree',return_value={cfg.SELECTOR:b'invalid or valid selector must refuse'}), mock.patch.object(absd_try,'read_state',side_effect=AssertionError('legacy enrollment reached state capture')), mock.patch.object(absd_try,'run_enroll',side_effect=AssertionError('legacy enrollment reached writer')):
                with self.assertRaises(absd_try.Refused) as caught:absd_try.enroll(Path(directory),key)
                self.assertEqual(caught.exception.reason,'managed_configuration')

class CurrentConsumers(unittest.TestCase):
    def test_boot_enrollment_status_uses_selected_keys_when_legacy_placeholder_is_empty(self):
        tree=files();tree['/ssh/authorized_keys']=b''
        public=b'ssh-ed25519 '+base64.b64encode(struct.pack('>I',11)+b'ssh-ed25519'+struct.pack('>I',32)+b'x'*32)+b'\n'
        tree[cfg.generation_path(2,2)]=public
        self.assertTrue(absd_try.enrolled(tree))
    def test_actual_storage_reader_decodes_required_marker(self):
        import test_storage_fence_resume as fixture
        import storage_fence_resume as recovery
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'image';tree=fixture.machine_files();tree[cfg.rr.SELECTED]=cfg.rr.selected_bytes('rel-a',True)
            fixture.build_image(path,tree)
            self.assertEqual(recovery.read_disk(path)['selected'],'rel-a')

class ProtocolAndRecovery(unittest.TestCase):
    def test_shared_selected_marker_vectors_and_missing_fence_refusal(self):
        for line in (ROOT/'release/selected.vectors').read_text().splitlines():
            if line.startswith('#'):continue
            name,verdict,identity,required,data=line.split('\t')
            with self.subTest(name=name):
                if verdict=='valid':self.assertEqual(cfg.rr.parse_selection(bytes.fromhex(data)),(identity,required=='1'))
                else:
                    with self.assertRaises(cfg.rr.Malformed):cfg.rr.parse_selection(bytes.fromhex(data))
        tree=files();tree[cfg.rr.SELECTED]=b'dev\n'
        with self.assertRaisesRegex(cfg.Refused,'fence'):cfg.boot_view(tree)
    def test_shared_selector_vectors(self):
        for line in (ROOT/'fsd/config-selector.vectors').read_text().splitlines():
            if not line or line.startswith('#'):continue
            name,verdict,known,data=line.split('\t')
            with self.subTest(name=name):
                if verdict=='valid':
                    state=cfg.State.decode(bytes.fromhex(data));self.assertEqual(state.good,int(known));self.assertEqual(state.encode(),bytes.fromhex(data))
                else:
                    with self.assertRaises(cfg.Refused):cfg.State.decode(bytes.fromhex(data))
    def test_pending_trial_boots_known_good_not_candidate_or_legacy(self):
        tree=files();tree[cfg.SELECTOR]=selector(revision=4,good=1,previous=0,pending=2,next_id=3)
        self.assertEqual(absd_try.endpoint(tree),('10.0.2.16','2201'))
    def test_every_interrupted_offline_prefix_keeps_old_selection_until_last_write(self):
        tree=files();old=absd_try.endpoint(tree)
        replacements=[('/etc/network.conf',b'address 10.0.2.18\nnetmask 255.255.255.0\n'),('/etc/sshd.conf',b'port 2203\n')]
        plan=cfg.offline_plan(tree,replacements)
        self.assertEqual(plan[0][0],cfg.SELECTOR);self.assertEqual(plan[-1][0],cfg.SELECTOR)
        for index,(path,data) in enumerate(plan):
            tree[path]=data
            self.assertEqual(absd_try.endpoint(tree),('10.0.2.18','2203') if index==len(plan)-1 else old)
        self.assertEqual(dict(cfg.terminal_files(plan))[cfg.SELECTOR],plan[-1][1])
        self.assertEqual(cfg.State.decode(plan[0][1]).next,cfg.State.decode(plan[-1][1]).next)
    def test_offline_refuses_pending_and_real_importer_plan_preserves_selector_order(self):
        tree=files();tree[cfg.SELECTOR]=selector(revision=4,good=1,previous=0,pending=2,next_id=3)
        with self.assertRaisesRegex(cfg.Refused,'pending'):cfg.offline_plan(tree,[('/etc/hostname',b'new-name\n')])
        tree=files();plan=cfg.offline_plan(tree,[('/etc/hostname',b'new-name\n')])
        import operator_image
        records=operator_image.em.import_plan_records([(4,plan)],initial_files=tree.items())
        self.assertEqual([entry['path'] for entry in records[0]['files']],[path for path,_ in plan])
        self.assertEqual(records[0]['files'][-1]['result_bytes'],56)
    def test_stale_plan_and_unretired_orphan_refuse_instead_of_growing_history(self):
        tree=files();expected=tree[cfg.SELECTOR];tree[cfg.SELECTOR]=selector(revision=3)
        with self.assertRaises(cfg.Refused):cfg.unchanged_selector(tree,expected)
        tree[cfg.generation_path(9,0)]=b'orphan'
        with self.assertRaises(cfg.Refused):cfg.offline_plan(tree,[('/etc/hostname',b'new-name\n')])
    def test_damaged_or_incomplete_generation_never_falls_back_to_legacy(self):
        tree=files();tree[cfg.SELECTOR]=b'bad'
        with self.assertRaises(cfg.Refused):cfg.boot_view(tree)
        tree=files();del tree[cfg.generation_path(2,3)]
        with self.assertRaises(cfg.Refused):cfg.boot_view(tree)

class OptionalNetAccess(unittest.TestCase):
    DEFAULT=b'absd-net-access/1\nresolver 10.0.2.3\nallow any 80 443 for remote\nallow any 80 443 for local\nbytes 67108864\n'
    DENY=b'absd-net-access/1\n'
    def test_declaration_appends_one_optional_component_after_the_required_four(self):
        self.assertEqual(cfg.PATHS[:4],('/etc/network.conf','/etc/sshd.conf','/ssh/authorized_keys','/etc/hostname'))
        self.assertEqual((cfg.PATHS[4],cfg.NAMES[4],cfg.REQUIRED),('/etc/net-access.conf','net-access.conf',4))
    def test_generation_without_the_component_is_complete_and_leaves_the_image_file(self):
        self.assertNotIn('/etc/net-access.conf',cfg.boot_view(files()))
        tree=files();tree['/etc/net-access.conf']=self.DENY
        view=cfg.boot_view(tree)
        self.assertEqual(view['/etc/net-access.conf'],self.DENY,'an installation older than the component keeps its policy')
        self.assertEqual(view['/etc/sshd.conf'],b'port 2202\n')
    def test_generation_with_the_component_is_what_boots(self):
        tree=files();tree['/etc/net-access.conf']=self.DEFAULT;tree[cfg.generation_path(2,4)]=self.DENY
        self.assertEqual(cfg.boot_view(tree)['/etc/net-access.conf'],self.DENY)
        tree[cfg.generation_path(2,4)]=b'x'*(cfg.MAX_FILE+1)
        with self.assertRaises(cfg.Refused):cfg.boot_view(tree)
    def test_offline_plan_stages_a_replacement_and_carries_or_omits_the_component(self):
        staged=lambda plan:{path:data for path,data in plan if path.endswith('/net-access.conf')}
        # Absent stays absent across an unrelated change: no file is invented.
        tree=files();plan=cfg.offline_plan(tree,[('/etc/hostname',b'new-name\n')])
        self.assertEqual(staged(plan),{})
        self.assertEqual(len([path for path,_ in plan if path.startswith('/absd/config/g')]),4)
        # A replacement goes into the new generation, not to the physical path sshd no longer reads.
        tree=files();plan=cfg.offline_plan(tree,[('/etc/net-access.conf',self.DENY)])
        self.assertEqual(staged(plan),{cfg.generation_path(3,4):self.DENY})
        self.assertNotIn('/etc/net-access.conf',dict(plan))
        self.assertEqual((plan[0][0],plan[-1][0]),(cfg.SELECTOR,cfg.SELECTOR))
        # A legacy physical file is never taken as the component: an unrelated
        # change goes through whatever that file is, and stages none of it.
        legacy=b'absd-net-access/1\nresolver 10.0.2.3\nallow example.org 443 for remote\n'
        for name,physical in (('usable',legacy),('empty',b''),('oversized',b'#'*(cfg.MAX_FILE+1)),('absent',None)):
            with self.subTest(legacy=name):
                tree=files()
                if physical is not None:tree['/etc/net-access.conf']=physical
                plan=cfg.offline_plan(tree,[('/etc/hostname',b'new-name\n')])
                self.assertEqual(staged(plan),{})
                self.assertNotIn('/etc/net-access.conf',dict(plan))
                for path,data in plan:tree[path]=data
                view=cfg.boot_view(tree)
                self.assertEqual(view['/etc/hostname'],b'new-name\n')
                self.assertEqual(view.get('/etc/net-access.conf'),physical,'the machine keeps its own file as it was')
        # An explicit replacement over a legacy file is staged and then decides.
        tree=files();tree['/etc/net-access.conf']=legacy
        plan=cfg.offline_plan(tree,[('/etc/net-access.conf',self.DENY)])
        self.assertEqual(staged(plan),{cfg.generation_path(3,4):self.DENY})
        for path,data in plan:tree[path]=data
        self.assertEqual(cfg.boot_view(tree)['/etc/net-access.conf'],self.DENY)
        # An empty replacement is refused, with or without a stored policy.
        for stored in (None,self.DEFAULT):
            tree=files()
            if stored:tree[cfg.generation_path(2,4)]=stored
            with self.assertRaisesRegex(cfg.Refused,'empty optional component'):cfg.offline_plan(tree,[('/etc/net-access.conf',b'')])
        # Present is carried into the next generation with the other four.
        tree=files();tree[cfg.generation_path(2,4)]=self.DEFAULT
        plan=cfg.offline_plan(tree,[('/etc/hostname',b'new-name\n')])
        self.assertEqual(staged(plan),{cfg.generation_path(3,4):self.DEFAULT})
        for path,data in plan:tree[path]=data
        view=cfg.boot_view(tree)
        self.assertEqual((view['/etc/net-access.conf'],view['/etc/hostname']),(self.DEFAULT,b'new-name\n'))

class NoSshLayout(unittest.TestCase):
    """What the file server of an image without SSH leaves after one boot:
    the generation has no file for an absent remote-access component and
    names the pair under /accounts (fsd/src/config_components.rs)."""
    def tree(self):
        prefix='/absd/config/g0000000000000001'
        return {'/accounts/local-login':b'verifier','/etc/network.conf':b'address dhcp\n','/etc/hostname':b'absd\n',
                prefix+'/network.conf':b'address dhcp\n',prefix+'/hostname':b'absd\n',prefix+'/remote.conf':b'port 22\n',
                '/absd/config/selector':selector(1,1,0,0,2),'/absd/selected':cfg.rr.selected_bytes('dev',True)}
    def test_the_declaration_of_each_selection_matches(self):
        with tempfile.TemporaryDirectory(prefix="config-declaration-") as directory:
            path=Path(directory)
            source=path/'declaration.rs'
            source.write_text('#[allow(dead_code)]\n#[path='+json.dumps(str(ROOT/'fsd/src/config_components.rs'))+'] mod declaration;\nfn main(){for c in declaration::COMPONENTS {println!("{}\\t{}\\t{}",String::from_utf8_lossy(c.logical),c.filename,c.optional);}}')
            for flags,paths,names in (([],cfg.PATHS,cfg.NAMES),(['--cfg','feature="no-ssh"'],cfg.NO_SSH_PATHS,cfg.NO_SSH_NAMES)):
                subprocess.run(['rustc','--edition=2024',*flags,str(source),'-o',str(path/'declaration')],check=True)
                rows=[line.split('\t') for line in subprocess.check_output([str(path/'declaration')],text=True).splitlines()]
                self.assertEqual([row[0] for row in rows],list(paths))
                self.assertEqual([row[1] for row in rows],list(names))
                self.assertEqual([row[2]=='true' for row in rows],list(cfg.OPTIONAL))
    def test_a_booted_no_ssh_image_is_read_and_its_absent_components_are_not_demanded(self):
        tree=self.tree()
        self.assertTrue(cfg.no_ssh(tree))
        view=cfg.boot_view(tree)
        self.assertEqual((view['/etc/network.conf'],view['/accounts/remote.conf']),(b'address dhcp\n',b'port 22\n'))
        self.assertNotIn('/accounts/authorized_keys',view)
        self.assertNotIn('/etc/sshd.conf',view)
        # A required component is still demanded.
        del tree['/absd/config/g0000000000000001/hostname']
        with self.assertRaisesRegex(cfg.Refused,'incomplete configuration generation: .*/hostname'):cfg.boot_view(tree)
    def test_an_offline_change_stages_the_no_ssh_names_and_no_empty_file(self):
        tree=self.tree()
        plan=cfg.offline_plan(tree,[('/etc/network.conf',b'address 10.0.2.15\nnetmask 255.255.255.0\n')])
        names=sorted(path for path,_ in plan if path.startswith('/absd/config/g0000000000000002/'))
        self.assertEqual(names,[cfg.generation_path(2,index,cfg.NO_SSH_NAMES) for index in (3,0,1)])
        for path,data in plan:tree[path]=data
        self.assertEqual(cfg.boot_view(tree)['/etc/network.conf'],b'address 10.0.2.15\nnetmask 255.255.255.0\n')
    def test_an_ssh_generation_without_keys_is_read_and_an_ssh_tree_is_not_taken_for_no_ssh(self):
        tree=files()
        self.assertFalse(cfg.no_ssh(tree))
        del tree['/absd/config/g0000000000000002/authorized_keys']
        view=cfg.boot_view(tree)
        self.assertEqual(view['/etc/sshd.conf'],b'port 2202\n')
        self.assertNotIn('/ssh/authorized_keys',view)
        # Both namespaces present is an SSH image (a base image keeps /ssh).
        tree['/accounts/x']=b'';tree['/ssh/local-login']=b'v'
        self.assertFalse(cfg.no_ssh(tree))

if __name__=='__main__':unittest.main()
