import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]

class CurrentCargoOutputTests(unittest.TestCase):
    """Real offline Cargo produces retained roots and fresh/warm JSON events."""

    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='mwm-current-cargo-')
        cls.root = pathlib.Path(cls.temp.name)
        cls.target = cls.root / 'target'
        (cls.root / 'src').mkdir()
        (cls.root / 'Cargo.toml').write_text(
            '[package]\nname="absd-kernel"\nversion="0.1.0"\nedition="2024"\n'
            '[features]\nretained=[]\nmwm-experiment=[]\n'
            '[profile.dev]\ndebug=0\nstrip=true\nincremental=false\n')
        (cls.root / 'src/main.rs').write_text('fn main() { let unused = 1; }\n')
        (cls.root / 'build.rs').write_text(
            'fn main() { let out=std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());'
            'let marker=if std::env::var_os("CARGO_FEATURE_RETAINED").is_some() {"retained"} else {"current"};'
            'std::fs::write(out.join("mwm_successor_producer.elf"),marker).unwrap();'
            'println!("cargo:warning=actual tiny build-script diagnostic"); }\n')
        cls.env = dict(os.environ, CARGO_TARGET_DIR=str(cls.target), CARGO_INCREMENTAL='0', CARGO_BUILD_JOBS='1', CARGO_NET_OFFLINE='true')
        for key in ['RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'RUSTC_WRAPPER', 'RUSTC_WORKSPACE_WRAPPER']:
            cls.env.pop(key, None)
        cls.metadata = cls.root / 'metadata.json'
        result = cls.cargo('metadata', '--format-version=1', '--no-deps')
        cls.metadata.write_text(result.stdout)
        cls.retained = cls.build('retained', 'retained')
        cls.current = cls.build('current', 'mwm-experiment')
        cls.warm = cls.build('warm', 'mwm-experiment')
        cls.pkg = next(p['id'] for p in json.loads(result.stdout)['packages']
                       if pathlib.Path(p['manifest_path']) == cls.root/'Cargo.toml')
        cls.records = [json.loads(line) for line in cls.current.read_text().splitlines()]
        cls.current_event = next(e for e in cls.records if e['reason']=='build-script-executed' and e['package_id']==cls.pkg)
        cls.allocated = sum(p.stat().st_blocks*512 for p in cls.target.rglob('*') if p.is_file())
        if cls.allocated > 8*1024**2:
            raise AssertionError(f'tiny Cargo target exceeds admitted 8MiB: {cls.allocated}')
        record_dir = os.environ.get('MWM_BUILD_FIX_RECORD_DIR')
        if record_dir:
            dest=pathlib.Path(record_dir)
            for name,path in [('metadata.json',cls.metadata),('retained.jsonl',cls.retained),('current.jsonl',cls.current),('warm.jsonl',cls.warm)]:
                shutil.copyfile(path,dest/name)
            (dest/'ACTUAL-CARGO.json').write_text(json.dumps({'scope':'actual installed offline Cargo fixture, not native kernel build',
                'cargo_version':subprocess.check_output(['cargo','--version'],text=True).strip(),
                'root_package_id':cls.pkg,'target_allocated_bytes':cls.allocated,
                'retained_producer_roots':len(list(cls.target.glob('debug/build/absd-kernel*/**/out/mwm_successor_producer.elf'))),
                'source_hashes':{name:hashlib.sha256((cls.root/name).read_bytes()).hexdigest() for name in ['Cargo.toml','build.rs','src/main.rs']}},indent=2)+'\n')

    @classmethod
    def cargo(cls, *args):
        result=subprocess.run(['cargo',args[0],'--offline','--manifest-path',str(cls.root/'Cargo.toml'),*args[1:]],
            cwd=cls.root,env=cls.env,capture_output=True,text=True)
        if result.returncode:
            raise AssertionError(f'actual Cargo failed: {result.stderr}')
        return result

    @classmethod
    def build(cls,label,feature):
        result=cls.cargo('rustc','--bin','absd-kernel','--features',feature,'--message-format=json')
        path=cls.root/(label+'.jsonl');path.write_text(result.stdout)
        return path

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def select(self, messages=None, metadata=None):
        return subprocess.run(['python3',str(ROOT/'scripts/cargo-build-output.py'),
            '--metadata',str(metadata or self.metadata),'--messages',str(messages or self.current),
            '--manifest-path',str(self.root/'Cargo.toml'),'--target-dir',str(self.target)],capture_output=True,text=True)

    def test_actual_current_invocation_selects_cold_and_warm_despite_retained_roots(self):
        # Cargo 1.98 nests the hash under the package name; older Cargo put
        # it in the package directory name. Count real files, not an unmatched
        # shell pattern, to keep the legacy exact-one selection ambiguous.
        producers=list(self.target.glob('debug/build/absd-kernel*/**/out/mwm_successor_producer.elf'))
        self.assertGreaterEqual(len(producers),2)
        self.assertEqual({path.read_text() for path in producers},{'retained','current'})
        old=subprocess.run(['sh','-c','test "$#" -eq 1',
                            'old-selector',*map(str,producers)],capture_output=True,text=True)
        self.assertNotEqual(old.returncode,0,'old exact-one glob must reproduce retained-root ambiguity')
        for messages in [self.current,self.warm]:
            selected=self.select(messages)
            self.assertEqual(selected.returncode,0,selected.stderr)
            self.assertIn('unused variable', selected.stderr)
            self.assertEqual(pathlib.Path(selected.stdout.strip()),pathlib.Path(self.current_event['out_dir']))
            self.assertEqual((pathlib.Path(selected.stdout.strip())/'mwm_successor_producer.elf').read_text(),'current')

    def test_wrong_missing_ambiguous_or_unsuccessful_current_identity_refuses(self):
        for case in ['wrong-package','missing','ambiguous','not-finished','failed','outside-target']:
            events=json.loads(json.dumps(self.records))
            event=next(e for e in events if e['reason']=='build-script-executed' and e['package_id']==self.pkg)
            if case=='wrong-package':event['package_id']='path+file://different#absd-kernel@0.1.0'
            if case=='missing':events.remove(event)
            if case=='ambiguous':events.insert(0,event.copy())
            if case=='not-finished':events=[e for e in events if e['reason']!='build-finished']
            if case=='failed':next(e for e in events if e['reason']=='build-finished')['success']=False
            if case=='outside-target':event['out_dir']=str(self.root)
            path=self.root/(case+'.jsonl');path.write_text(''.join(json.dumps(e)+'\n' for e in events))
            with self.subTest(case=case):
                result=self.select(path);self.assertNotEqual(result.returncode,0)
                reason=('outside the selected target' if case=='outside-target' else
                        'did not finish successfully' if case in ['not-finished','failed'] else
                        'no unique root build-script output')
                self.assertIn(reason,result.stderr)
        metadata=json.loads(self.metadata.read_text());metadata['packages'][0]['manifest_path']=str(self.root/'other/Cargo.toml')
        path=self.root/'wrong-manifest.json';path.write_text(json.dumps(metadata))
        result=self.select(metadata=path);self.assertNotEqual(result.returncode,0)
        self.assertIn('exactly one root manifest package',result.stderr)
        metadata=json.loads(self.metadata.read_text());metadata['packages'].append(metadata['packages'][0].copy())
        path=self.root/'ambiguous-manifest.json';path.write_text(json.dumps(metadata))
        result=self.select(metadata=path);self.assertNotEqual(result.returncode,0)
        self.assertIn('exactly one root manifest package',result.stderr)


if __name__ == "__main__":
    unittest.main()
