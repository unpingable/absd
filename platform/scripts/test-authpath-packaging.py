#!/usr/bin/env python3
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'scripts'))
UTILS = Path(subprocess.check_output(
    ['/bin/sh', '-ec', 'root=$1; . "$2"; absd_source UTILS', 'sh', str(ROOT), str(ROOT / 'scripts/inputs.sh')],
    text=True).strip())
COMMIT = '4606e24a1bcf4296222e881a18d5637460711be2'
TREE = '164fd909be8d23ee38669bf4960bc771f4786dba'


UNSETTLED = b'UNKNOWN: authority observation not settled\n'
OVERWRITTEN = b'UNKNOWN: fixture events overwritten\n'


def echo_window(transfers=8, reads=3, writes=2, closes=8, reason=b''):
    """authpath run -- /bin/echo as rendered: the child's events, oldest first,
    each close naming the transfer it closes."""
    text = b'authpath: level 2 (pipe/handle seam); level 3 remains open\n' + reason
    sequence = 100
    for operation, count in ((b'spawn-transfer', transfers), (b'pipe-read', reads),
                             (b'pipe-write', writes), (b'close', closes)):
        for index in range(count):
            sequence += 1
            text += (b'Delegation: cross process\n' if operation == b'spawn-transfer' else b'Authority check\n')
            text += b'  event=%d operation=%s enforcer=kernel\n' % (sequence, operation)
            text += b'  Authority decision: ALLOWED (none)\n  Component-reported outcome: DONE\n'
            if operation == b'spawn-transfer':
                text += b'  lineage=UNKNOWN (not observed)\n'
            else:
                text += b'  observed-lineage-event=%d\n' % (101 + index)
            text += b'  Independent effect witness: not established\n'
    return text


class AuthpathPackagingTests(unittest.TestCase):
    def test_pinned_input_matches_the_utils_revision(self):
        text = (ROOT / 'scripts/inputs.sh').read_text()
        self.assertIn(f'ABSD_UTILS_COMMIT={COMMIT}', text)
        self.assertIn(f'ABSD_UTILS_TREE={TREE}', text)
        self.assertEqual(subprocess.check_output(['git', '-C', str(UTILS), 'rev-parse', 'HEAD'], text=True).strip(), COMMIT)
        self.assertEqual(subprocess.check_output(['git', '-C', str(UTILS), 'rev-parse', 'HEAD^{tree}'], text=True).strip(), TREE)

    def stage(self, destination, source=UTILS, tree=TREE):
        script = ROOT / 'scripts/inputs.sh'
        return subprocess.run(['/bin/sh', '-ec', f'. "$1"; absd_stage_input Utils "$2" "$3" "$4" "$5"', 'sh', str(script), str(source), COMMIT, tree, str(destination)], capture_output=True, text=True)

    def test_archive_staging_is_exact_and_wrong_tree_is_refused(self):
        with tempfile.TemporaryDirectory() as work:
            staged = Path(work) / 'staged'
            staged.mkdir()
            result = self.stage(staged)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((staged / 'README.md').read_bytes(), (UTILS / 'README.md').read_bytes())
            self.assertEqual((staged / 'README.md').read_bytes(), subprocess.check_output(['git', '-C', str(UTILS), 'show', 'HEAD:README.md']))
        with tempfile.TemporaryDirectory() as work:
            result = self.stage(Path(work), tree='0' * 40)
            self.assertNotEqual(result.returncode, 0)

    def test_missing_and_dirty_sources_are_refused(self):
        with tempfile.TemporaryDirectory() as work:
            result = self.stage(Path(work), source=Path(work) / 'missing')
            self.assertNotEqual(result.returncode, 0)
        with tempfile.TemporaryDirectory() as work:
            clone = Path(work) / 'clone'
            subprocess.run(['git', 'clone', '-q', str(UTILS), str(clone)], check=True)
            subprocess.run(['git', '-C', str(clone), 'checkout', '-q', COMMIT], check=True)
            (clone / 'DIRTY').write_text('uncommitted')
            result = subprocess.run(['/bin/sh', '-ec', f'. "$1"; absd_require_clean_utils "$2"', 'sh', str(ROOT / 'scripts/inputs.sh'), str(clone)], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)

    def test_staging_precedes_locked_cargo_and_utils_is_not_a_binary(self):
        prepare = (ROOT / 'scripts/prepare-and-build.sh').read_text()
        self.assertLess(prepare.index('stage-utils.sh'), prepare.index('build -Z build-std'))
        check_all = (ROOT / 'scripts/check-all.sh').read_text()
        self.assertLess(check_all.index('stage-utils.sh'), check_all.index('test-authpath.py'))
        c_kit = (ROOT / 'scripts/build-c-kit.sh').read_text()
        self.assertLess(c_kit.index('stage-utils.sh'), c_kit.index('cargo +1.95.0 build'))
        self.assertIn('tree/target/absd-utils-source', c_kit)
        self.assertIn('"UTILS"', (ROOT / 'scripts/absd_inputs.py').read_text())
        locks = (ROOT / 'scripts/check-cargo-locks.py').read_text()
        self.assertLess(locks.index('stage("utils")'), locks.index('manifests = {}'))
        import operator_image as oi
        self.assertIn('authpath', oi.SHELL_BUILTINS)
        self.assertIn('authpath', oi.command_names())
        self.assertNotIn('authpath', oi.NATIVE)

    def test_external_manpage_covers_the_builtin(self):
        import manual_coverage
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root / 'man').mkdir()
            extra = root / 'staged-man'
            extra.mkdir()
            (extra / 'authpath.1').write_text('.Dt AUTHPATH 1\n.Nd explain observed authority paths\n')
            files = [('/share/man/whatis', b'authpath(1) - explain observed authority paths\n'),
                     ('/share/man/cat1/authpath.0', b'AUTHPATH(1) - explain observed authority paths\n')]
            self.assertEqual(manual_coverage.check(root, ['authpath'], files, extra_man_dirs=[extra]), 1)

    def test_receipt_and_operator_manifest_name_utils(self):
        receipt = (ROOT / 'scripts/operator_build_receipt.py').read_text()
        self.assertIn('ABSD_UTILS_COMMIT', receipt)
        self.assertIn('ABSD_UTILS_TREE', receipt)
        import operator_image as oi
        with tempfile.TemporaryDirectory() as work:
            out = Path(work)
            (out / oi.ISO).write_bytes(b'iso')
            old = os.environ.get('ABSD_UTILS_COMMIT')
            os.environ['ABSD_UTILS_COMMIT'] = COMMIT
            try:
                oi.manifest(out, ROOT / 'kernel', [], 'dev', ROOT, iso_sha256='0' * 64)
            finally:
                if old is None:
                    del os.environ['ABSD_UTILS_COMMIT']
                else:
                    os.environ['ABSD_UTILS_COMMIT'] = old
            self.assertIn(f'utils {COMMIT}\n', (out / 'MANIFEST').read_text())

    def test_ordinary_only_costs_never_call_authpath(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location('authpath_native', ROOT / 'scripts/authpath-native.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        commands = []
        class FakeMatrix:
            def ssh(self, command, timeout=None):
                commands.append(command)
                return 0, b'', b''
            def check(self, *args):
                pass
        result = module.AuthpathMatrix.costs(FakeMatrix(), samples=1, ordinary_only=True)
        self.assertEqual(commands, ['echo measured'])
        self.assertNotIn('traced_median_seconds', result)
        self.assertIn('matrix.costs(ordinary_only=args.ordinary_only)',
                      (ROOT / 'scripts/authpath-native.py').read_text())

    def test_cost_failures_keep_the_full_traced_output(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location('authpath_native', ROOT / 'scripts/authpath-native.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        output = b'BEGINNING-OF-TRACED-OUTPUT' + b'x' * 1700 + b'END-OF-TRACED-OUTPUT'
        class FakeMatrix:
            def ssh(self, command, timeout=None):
                if command == 'echo measured':
                    return 0, b'', b''
                return 2, output, b''
            def check(self, description, condition, detail):
                if not condition:
                    raise AssertionError(detail)
        with self.assertRaises(AssertionError) as caught:
            module.AuthpathMatrix.costs(FakeMatrix(), samples=1)
        self.assertIn('BEGINNING-OF-TRACED-OUTPUT', str(caught.exception))
        self.assertIn('END-OF-TRACED-OUTPUT', str(caught.exception))

    def test_native_failures_keep_the_full_command_output(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location('authpath_native', ROOT / 'scripts/authpath-native.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        output = b'BEGINNING-OF-OUTPUT' + b'x' * 1700 + b'END-OF-OUTPUT'
        success = (0, echo_window(), b'')
        for failure_at in (0, 1):
            with self.subTest(failure_at=failure_at):
                responses = [(0, output, b'')] if failure_at == 0 else [success, (0, output, b'')]
                class FakeMatrix:
                    def ssh(self, command, timeout=None):
                        return responses.pop(0)
                    def check(self, description, condition, detail):
                        if not condition:
                            raise AssertionError(detail)
                with self.assertRaises(AssertionError) as caught:
                    module.AuthpathMatrix.authpath(FakeMatrix())
                self.assertIn('BEGINNING-OF-OUTPUT', str(caught.exception))
                self.assertIn('END-OF-OUTPUT', str(caught.exception))

    def test_native_requires_an_ordinary_childs_whole_window(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location('authpath_native', ROOT / 'scripts/authpath-native.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        def first_failure(output, rc=0):
            failed = []
            class FakeMatrix:
                def ssh(self, command, timeout=None):
                    return (rc, output, b'') if command == 'authpath run -- /bin/echo' else (0, b'', b'')
                def check(self, description, condition, detail):
                    if not condition:
                        failed.append(description)
                        raise AssertionError(detail)
            try:
                module.AuthpathMatrix.authpath(FakeMatrix())
            except AssertionError:
                pass
            return failed[0]
        whole = "an ordinary child's whole event window is read across pages"
        complete = 'a real ordinary program runs under authpath'
        # The whole window, complete, exit 0: the fake's next command then fails a later check.
        self.assertNotIn(first_failure(echo_window(), rc=0), (whole, complete))
        # The window check does not decide completeness. Exit 2, the unsettled
        # reason or any other UNKNOWN line fails the completeness check, not the
        # window check (authpath-child-settlement).
        self.assertEqual(first_failure(echo_window(), rc=2), complete)
        self.assertEqual(first_failure(echo_window(reason=UNSETTLED), rc=2), complete)
        self.assertEqual(first_failure(echo_window(reason=UNSETTLED), rc=0), complete)
        self.assertEqual(first_failure(echo_window() + b'UNKNOWN: something else\n', rc=0), complete)
        # One page only, a count off by one, a repeated or unordered event, a close
        # that names no transfer or the wrong one, or a read that says the window
        # itself is not whole.
        self.assertEqual(first_failure(echo_window(transfers=4, closes=4), rc=0), whole)
        self.assertEqual(first_failure(echo_window(closes=7, reads=4), rc=0), whole)
        self.assertEqual(first_failure(echo_window(transfers=9, closes=9), rc=0), whole)
        self.assertEqual(first_failure(echo_window(reads=4), rc=0), whole)
        self.assertEqual(first_failure(echo_window() + b'  event=121 operation=close enforcer=kernel\n', rc=0), whole)
        self.assertEqual(first_failure(echo_window() + b'  event=7 operation=close enforcer=kernel\n', rc=0), whole)
        last = b'  event=121 operation=close enforcer=kernel\n  Authority decision: ALLOWED (none)\n  Component-reported outcome: DONE\n  observed-lineage-event=108\n'
        self.assertIn(last, echo_window())
        for lineage in (b'  observed-lineage-event=107\n', b'  observed-lineage-event=evicted (edge existed; record overwritten)\n',
                        b'  lineage=UNKNOWN (not observed)\n'):
            unlinked = echo_window().replace(last, last.replace(b'  observed-lineage-event=108\n', lineage))
            self.assertEqual(first_failure(unlinked, rc=0), whole)
        for reason in (b'authority event window incomplete', b'authority event query failed (-13)',
                       b'authority observation changed during capture'):
            self.assertEqual(first_failure(echo_window(reason=b'UNKNOWN: ' + reason + b'\n'), rc=2), whole)
            self.assertEqual(first_failure(echo_window(reason=b'UNKNOWN: ' + reason + b'\n'), rc=0), whole)

    def test_costs_and_loss_follow_the_settlement_contract(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location('authpath_native', ROOT / 'scripts/authpath-native.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        def passes(method, response, **kw):
            class FakeMatrix:
                def ssh(self, command, timeout=None):
                    return (0, b'', b'') if command == 'echo measured' else response
                def check(self, description, condition, detail):
                    if not condition:
                        raise AssertionError(description)
            try:
                method(FakeMatrix(), **kw)
            except AssertionError:
                return False
            return True
        costs, loss = module.AuthpathMatrix.costs, module.AuthpathMatrix.loss
        self.assertTrue(passes(costs, (0, echo_window(), b''), samples=1))
        self.assertFalse(passes(costs, (2, echo_window(), b''), samples=1))
        self.assertFalse(passes(costs, (2, echo_window(reason=UNSETTLED), b''), samples=1))
        self.assertFalse(passes(costs, (0, echo_window(reason=UNSETTLED), b''), samples=1))
        self.assertFalse(passes(costs, (0, echo_window(closes=7), b''), samples=1))
        self.assertFalse(passes(costs, (0, echo_window(reason=b'UNKNOWN: authority event window incomplete\n'), b''), samples=1))
        head = b'authpath: level 2 (pipe/handle seam); level 3 remains open\n'
        self.assertTrue(passes(loss, (2, head + OVERWRITTEN, b'')))
        self.assertFalse(passes(loss, (0, head + OVERWRITTEN, b'')))
        # Not observed, the unsettled reason that hid the verdict, nothing, or a
        # second reason: each fails (authpath-loss-observation).
        self.assertFalse(passes(loss, (2, head + b'UNKNOWN: fixture overwrite not observed\n', b'')))
        self.assertFalse(passes(loss, (2, head + UNSETTLED, b'')))
        self.assertFalse(passes(loss, (0, head, b'')))
        self.assertFalse(passes(loss, (2, head, b'')))
        self.assertFalse(passes(loss, (2, head + b'No authority events were retained for this authorized target.\n', b'')))
        self.assertFalse(passes(loss, (2, head + OVERWRITTEN + b'UNKNOWN: authority event query failed (-13)\n', b'')))
        # Each restored expectation names its row; the loss text has its own.
        native = (ROOT / 'scripts/authpath-native.py').read_text()
        self.assertEqual(native.count('authpath-child-settlement'), 3)
        self.assertEqual(native.count('authpath-loss-observation'), 1)
        loss_source = native[native.index('    def loss(self):'):native.index('    def costs(self')]
        self.assertIn('authpath-loss-observation', loss_source)
        self.assertNotIn('authpath-child-settlement', loss_source)
        # A pass says what it showed.
        self.assertIn('receipt["run_completeness"] = RUN_COMPLETENESS', native)
        self.assertIn('receipt["loss_observation"] = LOSS_OBSERVATION', native)
        self.assertIn('run=exit-0-settled loss=fixture-start-overwritten', native)
        self.assertIn('exits 0', module.RUN_COMPLETENESS)
        self.assertIn('2026-11-18', native)

    def test_deliberate_loss_runs_after_costs(self):
        native = (ROOT / 'scripts/authpath-native.py').read_text()
        self.assertIn('def loss(self):', native)
        self.assertLess(native.index('matrix.costs('), native.index('matrix.loss()'))

    def test_renderer_and_native_contract_include_external_manual_and_levels(self):
        render = (ROOT / 'scripts/render-man.sh').read_text()
        self.assertIn('target/absd-utils-source/man', render)
        native = (ROOT / 'scripts/authpath-native.py').read_text()
        for marker in ['AUTHPATH LEVEL 2', 'authpath run -- /bin/echo', 'Delegation: cross process', 'authpath check --loss', 'authpath inspect 1', 'level 3']:
            self.assertIn(marker, native)


if __name__ == '__main__':
    unittest.main()
