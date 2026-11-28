"""Run the actual post-reboot assertion against fresh and stale path bindings."""
import ast
import importlib.util
from pathlib import Path
import sys
import types
import unittest

SCRIPTS=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(SCRIPTS))
spec=importlib.util.spec_from_file_location('served_reboot_path',SCRIPTS/'served-matrix.py')
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def actual_assertion(tree, inflight, payload, source=None):
    source=Path(source or SCRIPTS/'served-matrix.py')
    syntax=ast.parse(source.read_text())
    assertion=next(n for n in ast.walk(syntax) if isinstance(n,ast.Expr)
                   and isinstance(n.value,ast.Call) and n.value.args
                   and isinstance(n.value.args[0],ast.Constant)
                   and n.value.args[0].value=='the image still mounts and holds the earlier file')
    matrix=m.ServedMatrix.__new__(m.ServedMatrix)
    matrix.checks=0
    exec(compile(ast.Module(body=[assertion],type_ignores=[]),str(source),'exec'),
         vars(m),dict(self=matrix,t=types.SimpleNamespace(tree=lambda:tree),inflight=inflight,payload=payload))


class Binding(unittest.TestCase):
    def test_reboot_reads_the_same_current_unique_writer_file(self):
        actual_assertion({'/home/operator/inflight-current.txt':b'current'},
                         '/home/operator/inflight-current.txt',b'current')

    def test_stale_fixed_filename_cannot_satisfy_current_writer(self):
        with self.assertRaises(m.sm.Failed):
            actual_assertion({'/home/operator/inflight.txt':b'current'},
                             '/home/operator/inflight-current.txt',b'current')


if __name__=='__main__':
    unittest.main()
