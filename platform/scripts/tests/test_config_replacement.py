"""Actual same-target constructors and real format-2 readers; no guest boot.
Candidate admission is substituted so tripwires can prove refusal before any
candidate allocation, image replacement or directory deletion.
"""
from contextlib import contextmanager
import hashlib
import importlib.util
import lzma
import shutil
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

SCRIPTS=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(SCRIPTS))
import absd_try as preview
import config_generation as cfg
import release_record as rr
import storage_fence_state as guard
import test_storage_fence_resume as fixture
spec=importlib.util.spec_from_file_location('replacement_release',SCRIPTS/'release.py')
rel=importlib.util.module_from_spec(spec);spec.loader.exec_module(rel)

def legacy():
    return {rr.SELECTED:rr.selected_bytes('rel-a'),'/releases/rel-a/release':rr.record_text('rel-a').encode(),
            guard.PATH:guard.FRESH,guard.RESUME_PATH:guard.RESUME_NONE,
            '/ssh/authorized_keys':b'old release-default public key\n'}

def managed():
    tree=legacy();tree[rr.SELECTED]=rr.selected_bytes('rel-a',True)
    tree[cfg.SELECTOR]=cfg.State(2,1,0,0,2).encode()
    for index in range(4):tree[cfg.generation_path(1,index)]=b'new selected authority\n'
    return tree

def digest(path):
    with path.open('rb') as source:return hashlib.file_digest(source,'sha256').hexdigest()

def snapshot(path):
    result={}
    for entry in [path,*path.rglob('*')]:
        state=entry.stat()
        result[str(entry.relative_to(path))]=(state.st_mode,state.st_ino,state.st_mtime_ns,state.st_ctime_ns,
                                             digest(entry) if entry.is_file() else None)
    return result

class Replacement(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.machine=self.root/'machine';self.machine.mkdir()
        self.key=self.root/'candidate.pub';self.key.write_bytes(b'public fixture only')
        self.args=SimpleNamespace(release='unused-candidate',kernel='unused-kernel',target=self.machine,
                                  replace=True,target_identity='fixture')
    def write(self,tree,preview_disk=False):
        image=self.machine/(preview.DISK if preview_disk else rel.IMAGE)
        fixture.build_image(image,tree)
        if preview_disk:(self.machine/preview.MARKER).write_text('fixture\n')
        return image
    def install(self):
        with mock.patch.object(rel,'Release',return_value=object()),mock.patch.object(rel,'check_kernel',return_value=Path('unused')),mock.patch.object(rel,'install',side_effect=AssertionError('candidate writer reached')),mock.patch.object(rel.tempfile,'TemporaryDirectory',side_effect=AssertionError('candidate allocation reached')),mock.patch.object(rel.os,'replace',side_effect=AssertionError('disk replacement reached')):
            rel.cmd_install(self.args,log=lambda _:None)
    def create(self):
        with mock.patch.object(preview,'key_lines',return_value=[b'fixture']),mock.patch.object(preview,'verify_assets',return_value={}),mock.patch.object(preview.shutil,'rmtree',side_effect=AssertionError('directory deletion reached')),mock.patch.object(preview.lzma,'open',side_effect=AssertionError('candidate disk allocation reached')):
            preview.create(self.machine,self.root/'assets',self.key,replace=True)
    def test_managed_install_refuses_before_lock_or_candidate_writer(self):
        self.write(managed());before=snapshot(self.machine)
        with self.assertRaises(rel.Failed):self.install()
        self.assertEqual(snapshot(self.machine),before)
    def test_managed_preview_refuses_before_lock_or_deletion(self):
        self.write(managed(),True);before=snapshot(self.machine)
        with self.assertRaises(preview.Refused):self.create()
        self.assertEqual(snapshot(self.machine),before)
    def test_unknown_states_refuse_both_actual_constructors(self):
        cases={}
        cases['missing-selected']=legacy();del cases['missing-selected'][rr.SELECTED]
        cases['bad-selected']={**legacy(),rr.SELECTED:b'bad marker\x00'}
        cases['missing-record']=legacy();del cases['missing-record']['/releases/rel-a/release']
        cases['bad-record']={**legacy(),'/releases/rel-a/release':b'bad'}
        cases['wrong-record']={**legacy(),'/releases/rel-a/release':rr.record_text('rel-b').encode()}
        cases['orphan-root']={**legacy(),cfg.ROOT:b'not a directory'}
        cases['fence-only']={**legacy(),rr.SELECTED:rr.selected_bytes('rel-a',True)}
        cases['bad-selector']={**managed(),cfg.SELECTOR:b'bad'}
        cases['missing-fence']={**managed(),rr.SELECTED:rr.selected_bytes('rel-a')}
        cases['orphan-store']={**legacy(),cfg.generation_path(9,2):b'old authority'}
        cases['pending']={**managed(),cfg.SELECTOR:cfg.State(3,1,0,2,3).encode()}
        for name,tree in cases.items():
            for is_preview in (False,True):
                with self.subTest(name=name,preview=is_preview),tempfile.TemporaryDirectory(dir=self.root) as directory:
                    saved=self.machine;self.machine=Path(directory);self.args.target=self.machine
                    self.write(tree,is_preview);before=snapshot(self.machine)
                    with self.assertRaises(preview.Refused if is_preview else rel.Failed):
                        self.create() if is_preview else self.install()
                    self.assertEqual(snapshot(self.machine),before)
                    self.machine=saved;self.args.target=saved
    def test_shared_preflight_requires_complete_namespace(self):
        image=self.write(legacy());tree=rel.Target(self.machine).tree()
        namespace=rel.oi.namespace(image)
        with self.assertRaises(TypeError):cfg.refuse_destructive_replacement(tree)
        for incomplete in (None,{},tree,{name:record for name,record in namespace.items() if name!='/releases'}):
            with self.subTest(namespace=incomplete),self.assertRaises(cfg.Refused):
                cfg.refuse_destructive_replacement(tree,namespace=incomplete)
        cfg.refuse_destructive_replacement(tree,namespace=namespace)
    def test_empty_orphan_store_directory_is_not_hidden_by_file_only_readers(self):
        for is_preview in (False,True):
            image=self.write(legacy(),is_preview)
            fixture.build_image(image,legacy(),directories=(cfg.ROOT,))
            self.assertNotIn(cfg.ROOT,preview.read_tree(image))
            self.assertIn(cfg.ROOT,preview.read_state(image)['objects'])
            before=snapshot(self.machine)
            with self.assertRaises(preview.Refused if is_preview else rel.Failed):
                self.create() if is_preview else self.install()
            self.assertEqual(snapshot(self.machine),before)
    def test_unreadable_existing_disk_refuses_without_effects(self):
        for is_preview in (False,True):
            image=self.write(legacy(),is_preview);image.write_bytes(b'not a disk')
            before=snapshot(self.machine)
            with self.assertRaises(preview.Refused if is_preview else rel.Failed):
                self.create() if is_preview else self.install()
            self.assertEqual(snapshot(self.machine),before)
    def test_fresh_and_valid_legacy_install_reach_existing_writer(self):
        for existing in (False,True):
            if existing:self.write(legacy())
            with self.subTest(existing=existing),self.assertRaisesRegex(AssertionError,'candidate writer reached'):self.install()
    def test_legacy_preview_reaches_existing_deletion(self):
        self.write(legacy(),True)
        with self.assertRaisesRegex(AssertionError,'directory deletion reached'):self.create()
    def test_actual_fresh_and_legacy_preview_copy_and_validate_new_disk(self):
        assets=self.root/'assets';assets.mkdir();raw=assets/'source.raw'
        tree=legacy();tree['/ssh/authorized_keys']=b''
        fixture.build_image(raw,tree)
        packed=assets/'disk.xz'
        with raw.open('rb') as source,lzma.open(packed,'wb') as dest:shutil.copyfileobj(source,dest)
        doc={'release':{'id':'rel-a'},'assets':{'disk':{'name':packed.name,'raw_bytes':raw.stat().st_size,'raw_sha256':digest(raw)}}}
        raw.unlink()
        for role,name in [('operator_iso',preview.OPERATOR_ISO),('enroll_iso',preview.ENROLL_ISO)]:
            path=assets/name;path.write_bytes(b'ISO fixture; never executed')
            doc['assets'][role]={'name':name,'sha256':digest(path)}
        (assets/preview.MANIFEST).write_text('prevalidated candidate manifest fixture')
        for existing in (False,True):
            with self.subTest(existing=existing),tempfile.TemporaryDirectory(dir=self.root) as directory:
                machine=Path(directory)/'target'
                if existing:
                    machine.mkdir();fixture.build_image(machine/preview.DISK,legacy())
                    (machine/preview.MARKER).write_text('fixture')
                with mock.patch.object(preview,'key_lines',return_value=[b'fixture']),mock.patch.object(preview,'verify_assets',return_value=doc),mock.patch.object(preview,'enroll') as enroll,mock.patch.object(preview,'say'):
                    preview.create(machine,assets,self.key,replace=existing)
                enroll.assert_called_once()
                self.assertEqual(preview.read_tree(machine/preview.DISK),tree)
    def test_managed_restore_and_migration_share_pre_effect_refusal(self):
        self.write(managed());before=snapshot(self.machine)
        self.args.recovery_point_sha256=None;self.args.expected_release=None
        self.args.clone=False;self.args.backup='must-not-read'
        with mock.patch.object(rel,'validate_backup',side_effect=AssertionError('backup allocation reached')),self.assertRaises(rel.Failed):
            rel.cmd_restore(self.args,log=lambda _:None)
        with mock.patch.object(rel,'Release',return_value=object()),mock.patch.object(rel,'check_kernel',return_value=Path('unused')),mock.patch.object(rel,'migrate',side_effect=AssertionError('migration writer reached')),self.assertRaises(rel.Failed):
            rel.cmd_migrate(self.args,log=lambda _:None)
        self.assertEqual(snapshot(self.machine),before)
    def test_install_refuses_source_disappearing_after_inspection(self):
        image=self.write(legacy());original=rel.Target.mutation
        @contextmanager
        def transition(target,**kwargs):
            with original(target,**kwargs):image.unlink();yield
        with mock.patch.object(rel.Target,'mutation',transition),self.assertRaisesRegex(rel.Failed,'disappeared'):self.install()
    def test_install_rechecks_actual_disk_under_existing_mutation(self):
        image=self.write(legacy());original=rel.Target.mutation
        @contextmanager
        def transition(target,**kwargs):
            with original(target,**kwargs):
                fixture.build_image(image,managed());yield
        with mock.patch.object(rel.Target,'mutation',transition),self.assertRaises(rel.Failed):self.install()
        self.assertEqual(rel.Target(self.machine).tree()[rr.SELECTED],rr.selected_bytes('rel-a',True))
    def test_preview_rechecks_actual_disk_under_existing_lock(self):
        image=self.write(legacy(),True);original=preview.machine_lock
        @contextmanager
        def transition(machine):
            with original(machine):
                fixture.build_image(image,managed());yield
        with mock.patch.object(preview,'machine_lock',transition),self.assertRaises(preview.Refused):self.create()
        self.assertEqual(preview.read_tree(image)[rr.SELECTED],rr.selected_bytes('rel-a',True))

if __name__=='__main__':unittest.main()
