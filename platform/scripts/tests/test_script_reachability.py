"""Static execution/import graph controls; analyzed scripts never run."""
from pathlib import Path
import contextlib
import importlib.util
import io
import json
import subprocess
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('script_reachability_test',ROOT/'scripts/script_reachability.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Reachability(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.deck=self.root/'deck.sh';self.inventory=self.root/'inventory.tsv';self.baseline=self.root/'baseline.json'
        self.write('scripts/check-all.sh','#!/bin/sh\n')
        self.deck.write_text('cd $R/platform || exit 1\n');self.inventory.write_text('');self.baseline.write_text('{"schema_version":1,"entries":{}}\n')
    def write(self,path,text):
        p=self.root/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(text);return p
    def report(self):return m.analyze(self.root,self.deck,self.inventory,self.baseline)
    def test_three_real_roots_and_transitive_imports(self):
        self.write('scripts/check-all.sh','python3 -I "$root/scripts/test_entry.py"\n')
        self.write('scripts/test_entry.py','import helper\nraise RuntimeError("must never execute")\n')
        self.write('scripts/helper.py','from nested import logic_leaf\n')
        self.write('scripts/nested/logic_leaf.py','def judge(x): return x\n')
        self.write('scripts/test_deck.py','pass\n');self.deck.write_text('cd $R/kernel\npython3 scripts/test_foreign.py\ncd $R/platform || exit 1\ntimeout 5 python3 -I scripts/test_deck.py\n')
        self.write('scripts/test_inventory.py','pass\n');self.inventory.write_text('platform\tx\tcheap\tALWAYS\tpython3 -I scripts/test_inventory.py\n')
        result=self.report();self.assertEqual(result['unreachable'],[])
        chain=result['reachable']['scripts/nested/logic_leaf.py'];self.assertIn('scripts/helper.py',chain)
        self.assertIn('scripts/test_entry.py',chain)
    def test_shell_wrapper_and_explicit_python_loader(self):
        self.write('scripts/check-all.sh','if true; then\n  env MODE=core nice -n 10 sh "$root/scripts/wrapper.sh" \\\n    --fixture\nfi\n')
        self.write('scripts/wrapper.sh','python3 -B -I "$root/scripts/load.py"\n')
        self.write('scripts/load.py',"import importlib.util\nfrom pathlib import Path\nhere=Path(__file__).parent\nspec=importlib.util.spec_from_file_location('judge',here/'judge_loaded.py')\n")
        self.write('scripts/judge_loaded.py','def judge(x):return x\n')
        self.assertEqual(self.report()['unreachable'],['scripts/judge_loaded.py'])
        self.write('scripts/load.py',"import runpy\nrunpy.run_path('scripts/judge_loaded.py')\n")
        self.assertEqual(self.report()['unreachable'],[])
    def test_unquoted_environment_values_and_braced_roots(self):
        self.write('scripts/test_environment.py','pass\n')
        for assignment in ('ABSD_DISK=$reference/disk.img', 'MODE=${profile:-core}'):
            with self.subTest(assignment=assignment):
                self.write('scripts/check-all.sh',assignment+' python3 -I "${root}/scripts/test_environment.py"\n')
                self.assertEqual(self.report()['unreachable'],[])

    def test_known_command_target_survives_dynamic_later_arguments(self):
        self.write('scripts/check-all.sh','python3 scripts/launcher.py\n')
        self.write('scripts/launcher.py',"import subprocess,sys\nfrom pathlib import Path\nroot=Path(__file__).parent\nsubprocess.run([sys.executable, str(root/'test_child.py'), '--work', args.work])\n")
        self.write('scripts/test_child.py','pass\n')
        self.assertEqual(self.report()['unreachable'],[])

    def test_invalid_inline_fixture_is_not_an_analyzer_syntax_failure(self):
        self.write('scripts/check-all.sh','python3 scripts/launcher.py\n')
        self.write('scripts/launcher.py',"import subprocess,sys\nsubprocess.run([sys.executable,'-c','not valid Python !!!'])\n")
        result=self.report();self.assertEqual(result['unreachable'],[])
        self.assertTrue(any('inline Python' in row['detail'] for row in result['unresolved']))

    def test_python_modules_need_no_self_declared_oracle_label(self):
        self.write('scripts/verdict_logic.py','def evaluate(text): return text == "ok"\n')
        self.assertEqual(self.report()['unreachable'],['scripts/verdict_logic.py'])

    def test_package_qualified_import_and_cycle(self):
        self.write('scripts/check-all.sh','python3 scripts/test_entry.py\n')
        self.write('scripts/test_entry.py','from scripts import helper\n')
        self.write('scripts/helper.py','import test_entry\n')
        self.assertEqual(self.report()['unreachable'],[])

    def test_comments_echo_and_source_reads_are_not_callers(self):
        self.write('scripts/check-all.sh','# python3 scripts/test_dead.py\necho python3 scripts/test_dead.py\npython3 scripts/inspect.py\n')
        self.write('scripts/inspect.py',"from pathlib import Path\nPath('test_dead.py').read_text()\nname='test_dead.py'\n")
        self.write('scripts/test_dead.py','pass\n')
        self.assertEqual(self.report()['unreachable'],['scripts/test_dead.py'])
    def test_frozen_baseline_exposes_new_orphans_and_must_shrink_when_reached(self):
        self.write('scripts/test_known.py','pass\n')
        self.baseline.write_text(json.dumps({'schema_version':1,'entries':{'scripts/test_known.py':'host tests/controls'}}))
        original=self.baseline.read_bytes()
        first=self.report();self.assertEqual(first['new_unreachable'],[])
        self.assertEqual(first['baseline_unreached'],{'scripts/test_known.py':'host tests/controls'})
        self.write('scripts/tests/test_new_orphan.py','pass\n')
        second=self.report();self.assertEqual(second['new_unreachable'],['scripts/tests/test_new_orphan.py'])
        self.assertEqual(self.baseline.read_bytes(),original)
        self.write('scripts/check-all.sh','python3 scripts/test_known.py\n')
        self.assertEqual(self.report()['baseline_reached'],['scripts/test_known.py'])
        self.baseline.write_text('{"schema_version":1,"entries":{}}')
        self.assertEqual(self.report()['baseline_reached'],[])
        self.baseline.write_text('{"schema_version":1,"entries":{"scripts/test_known.py":""}}')
        with self.assertRaises(ValueError):self.report()

    def test_cli_requires_baseline_removal_after_a_caller_is_added(self):
        self.write('scripts/test_known.py','raise RuntimeError("must not run")\n')
        self.write('scripts/check-all.sh','python3 scripts/test_known.py\n')
        self.baseline.write_text('{"schema_version":1,"entries":{"scripts/test_known.py":"host tests/controls"}}')
        args=[sys.executable,'-B','-I',str(ROOT/'scripts/script_reachability.py'),'--worktree',str(self.root),'--deck-template',str(self.deck),'--inventory',str(self.inventory),'--baseline',str(self.baseline)]
        p=subprocess.run(args,capture_output=True,text=True)
        self.assertEqual(p.returncode,1,p.stderr);self.assertIn('BASELINE_REACHED scripts/test_known.py',p.stdout)
        self.baseline.write_text('{"schema_version":1,"entries":{}}')
        p=subprocess.run(args,capture_output=True,text=True)
        self.assertEqual(p.returncode,0,p.stdout+p.stderr)
        self.assertIn('unresolved_dynamic_sites=0',p.stdout)

    def test_duplicate_baseline_fields_are_refused(self):
        self.baseline.write_text('{"schema_version":1,"entries":{},"entries":{}}')
        with self.assertRaises(ValueError):self.report()

    def test_cli_nonzero_without_script_execution(self):
        self.write('scripts/test_new.py','raise RuntimeError("must not run")\n')
        args=[sys.executable,'-B','-I',str(ROOT/'scripts/script_reachability.py'),'--worktree',str(self.root),'--deck-template',str(self.deck),'--inventory',str(self.inventory),'--baseline',str(self.baseline)]
        p=subprocess.run(args,capture_output=True,text=True)
        self.assertEqual(p.returncode,1,p.stderr);self.assertIn('UNREACHABLE_NEW scripts/test_new.py',p.stdout)
        self.assertNotIn('must not run',p.stderr)

    def test_importing_a_test_does_not_run_its_tests(self):
        self.write('scripts/check-all.sh','python3 scripts/runner.py\n')
        self.write('scripts/runner.py','import test_hidden\n')
        self.write('scripts/test_hidden.py','import helper\n')
        self.write('scripts/helper.py','pass\n')
        self.assertIn('scripts/test_hidden.py',self.report()['new_unreachable'])
        self.write('scripts/runner.py','import runpy\nrunpy.run_path("scripts/test_hidden.py")\n')
        self.assertEqual(self.report()['unreachable'],[])

    def test_extended_check_all_wrapper_is_an_execution_edge(self):
        self.write('scripts/check-all.sh','extended env MODE=full python3 scripts/test_extended.py\n')
        self.write('scripts/test_extended.py','pass\n')
        self.assertEqual(self.report()['new_unreachable'],[])
        self.write('scripts/check-all.sh','echo unwired\n')
        self.assertEqual(self.report()['new_unreachable'],['scripts/test_extended.py'])

    def test_deleted_baseline_entry_blocks_cli(self):
        self.baseline.write_text('{"schema_version":1,"entries":{"scripts/test_gone.py":"host tests/controls"}}')
        args=[sys.executable,'-B','-I',str(ROOT/'scripts/script_reachability.py'),'--worktree',str(self.root),'--deck-template',str(self.deck),'--inventory',str(self.inventory),'--baseline',str(self.baseline)]
        p=subprocess.run(args,capture_output=True,text=True)
        self.assertEqual(p.returncode,1,p.stdout+p.stderr)
        self.assertIn('BASELINE_MISSING scripts/test_gone.py',p.stdout)

    def test_outside_scripts_tests_are_orphans_until_executed(self):
        for name in ('userland/test_tar.py','userland/diff/test.py','hexdump/test_new.py'):
            self.write(name,'raise RuntimeError("analyzed body must not run")\n')
        self.assertEqual(self.report()['new_unreachable'],['hexdump/test_new.py','userland/diff/test.py','userland/test_tar.py'])
        self.write('scripts/check-all.sh','python3 userland/test_tar.py\npython3 userland/diff/test.py\npython3 hexdump/test_new.py\n')
        self.assertEqual(self.report()['new_unreachable'],[])

    def test_outside_scripts_baseline_accepts_only_relative_test_paths(self):
        self.write('userland/test_tar.py','pass\n')
        self.baseline.write_text('{"schema_version":1,"entries":{"userland/test_tar.py":"host tests/controls"}}')
        self.assertEqual(self.report()['baseline_unreached'],{'userland/test_tar.py':'host tests/controls'})
        for name in ('../test_escape.py','/test_absolute.py','userland/*.py','userland/not_a_test.py'):
            self.baseline.write_text(json.dumps({'schema_version':1,'entries':{name:'host tests/controls'}}))
            with self.assertRaises(ValueError):self.report()

if __name__=='__main__':unittest.main()
