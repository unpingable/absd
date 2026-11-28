import json,os,subprocess,sys
from pathlib import Path

if not __debug__ or (not sys.flags.ignore_environment and os.environ.get("PYTHONOPTIMIZE")):
    raise SystemExit("pdpmake: optimized Python is refused")


def _oracle_require(condition, message=None):
    """Keep verdict checks and lazy diagnostics under optimization."""
    if not condition:
        if message is None:
            raise AssertionError("oracle check failed")
        raise AssertionError(message())


binary=Path(sys.argv[1]).resolve();root=Path(sys.argv[2]);root.mkdir()
results=[]
def check(name,makefile,args,rc,contains=(),absent=()):
 d=root/name;d.mkdir();(d/'Makefile').write_text(makefile)
 env={k:v for k,v in os.environ.items() if k not in ('MAKEFLAGS','MAKE','PDPMAKE_POSIXLY_CORRECT','PDPMAKE_PRAGMAS')}
 p=subprocess.run([str(binary),'-r',*args],cwd=d,env=env,capture_output=True,text=True,timeout=10)
 text=p.stdout+p.stderr;ok=p.returncode==rc and all(x in text for x in contains) and all(x not in text for x in absent)
 results.append(dict(case=name,passed=ok,rc=p.returncode,stdout=p.stdout,stderr=p.stderr))
check('success','all:\n\ttrue\n',[],0,['MOCK shell=/bin/absd-sh ignore=0 command=true'])
check('exit','all:\n\texit7\n',[],2,['exit 7'])
check('ignored','all:\n\t-exit7\n\ttrue\n',[],0,['ignore=1 command=exit7','command=true'])
check('global-ignore','all:\n\texit7\n', ['-i'],0,['ignore=1'])
check('dot-ignore','.IGNORE: all\nall:\n\texit7\n',[],0,['ignore=1'])
check('fault-not-ignored','all:\n\t-fault\n\ttrue\n', ['-ik'],2,['fault'],['command=true'])
check('killed-not-ignored','all:\n\t-killed\n', ['-i'],2,['killed'])
check('infrastructure-not-ignored','all:\n\t-refused\n', ['-ik'],2,['not started'])
check('pending-fatal','all: a b\na:\n\tpending\nb:\n\ttrue\n',['-k'],2,['cleanup'],['command=true'])
check('keep-going','all: bad good\nbad:\n\texit7\ngood:\n\ttrue\n',['-k'],1,['command=true','exit 7'])
check('dependency-blocked','all: bad\n\ttrue\nbad:\n\texit7\n',['-k'],1,['exit 7'],['command=true'])
check('shell-override','SHELL=/custom/shell\nall:\n\ttrue\n',[],0,['shell=/custom/shell'])
check('evaluation','X != emit\nall:\n\techo [$(X)]\n',[],0,['command=echo [  alpha beta ]'])
check('eval-nonzero','X != exit7\nall:\n\techo [$(X)]\n',[],0,['command=echo [  alpha beta ]'])
check('evaluation-posix','.POSIX:\nX != emit\nall:\n\techo [$(X)]\n',[],0,['command=echo [alpha beta ]'])
(root/'RESULTS.json').write_text(json.dumps(results,indent=2)+'\n')
for r in results:print(('PASS' if r['passed'] else 'FAIL'),r['case'])
_oracle_require(all(r['passed'] for r in results), lambda: results)
