#!/usr/bin/env python3
"""Actual C header/caller linked to Rust construction exports; host syscall stubs only."""
import os,resource,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
source=(ROOT/'runtime/src/process.rs').read_text()
start=source.index('#[repr(C)]\npub struct RawSpawn {')
end=source.index('\n}',start)+2
fixture=(ROOT/'tests/fixtures/c_construction.rs.in').read_text().replace('@RAW_SPAWN@',source[start:end]).replace('@CONSTRUCTION@',str(ROOT/'runtime/src/construction.rs'))
with tempfile.TemporaryDirectory(prefix='absd-c-construction-') as temporary:
 work=Path(temporary);rust=work/'fixture.rs';rust.write_text(fixture)
 library=work/'libfixture.a'
 subprocess.run(['rustc','--edition=2024','--crate-type=staticlib',str(rust),'-o',str(library)],check=True)
 for name,changed in [('production',False),('wrong-spawn-layout',True)]:
  include=work/name/'absd';include.mkdir(parents=True)
  header=(ROOT/'c/include/absd/runtime.h').read_text()
  if changed:
   assert header.count('uint64_t handles[3];')==1
   header=header.replace('uint64_t handles[3];','uint64_t handles[4];')
  (include/'runtime.h').write_text(header)
  binary=work/name/'caller'
  subprocess.run([os.environ.get('CC','cc'),'-std=c11','-Wall','-Wextra','-Werror','-I'+str(include.parent),str(ROOT/'tests/fixtures/c_construction.c'),str(library),'-ldl','-lpthread','-lm','-o',str(binary)],check=True)
  run=subprocess.run([str(binary)],capture_output=True,text=True,preexec_fn=lambda:resource.setrlimit(resource.RLIMIT_CORE,(0,0)))
  if changed:
   assert run.returncode!=0 and 'Assertion' in run.stderr,(run.returncode,run.stderr)
   print('RED wrong-spawn-layout: actual C caller rejects disagreement with Rust size/offsets',flush=True)
  else:
   assert run.returncode==0,(run.returncode,run.stderr)
   print('PASS actual C/Rust spawn layout and construction/failed-start ABI; syscall effects are host stubs',flush=True)
