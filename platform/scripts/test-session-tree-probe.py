#!/usr/bin/env python3
"""Actual controlled-probe observation oracles, with failing negative controls."""
from pathlib import Path
import subprocess
import tempfile
ROOT = Path(__file__).resolve().parents[1]
source = (ROOT / 'src/bin/session_tree_probe.rs').read_text()
rows = source[source.index('#[derive(Clone, Copy)]'):source.index('fn rows()')]
subtree = source[source.index('fn subtree('):source.index('fn two_accounts(')]
effects = source[source.index('const ACK_BYTES:'):source.index('fn rpc(')]
fixture = (ROOT / 'tests/fixtures/session_tree_oracle.rs.in').read_text()
fixture = fixture.replace('// PRODUCTION_EFFECT_BYTES', effects)
production = fixture.replace('// PRODUCTION_ROWS', rows).replace('// PRODUCTION_SUBTREE', subtree)
mutants = [
    ('fault-as-killed', production.replace('terminal.state != 7', '!matches!(terminal.state, 6 | 7)')),
    ('owned-as-departed', production.replace(' || terminal.cpu != u64::MAX', '')),
    ('lost-acknowledged-data', production.replace("old[..ACK_BYTES] != vec![b'A'; ACK_BYTES]", 'false')),
    ('partial-request-as-write', production.replace('mode != "effect-lost-write-reply" && !suffix.is_empty()', 'false && mode != "effect-lost-write-reply" && !suffix.is_empty()')),
    ('all-rows-are-subtree', fixture.replace('// PRODUCTION_ROWS', rows).replace('// PRODUCTION_SUBTREE', 'fn subtree(_: u64) -> Checked<Vec<Row>> { rows() }')),
]
with tempfile.TemporaryDirectory(prefix='absd-session-tree-oracle-') as temporary:
    work = Path(temporary)
    begin=source[source.index('fn begin('):source.index('fn expect_begin(')]
    raw=r'''
use std::sync::Mutex;
struct Facts{query:i64,result:i64,calls:usize}
static FACTS:Mutex<Facts>=Mutex::new(Facts{query:0,result:0,calls:0});
unsafe fn syscall3(number:u64,a0:u64,a1:u64,a2:u64)->i64{
 let mut f=FACTS.lock().unwrap();assert_eq!(number,52,"capacity probe must negotiate/use Construct");f.calls+=1;
 assert_eq!(a2,0);if a0==0{assert_eq!(a1,0);return f.query;}
 assert_eq!(a1,(1<<34)|(1<<37));let request=unsafe{std::slice::from_raw_parts(a0 as*const u64,4)};
 assert_eq!(&request[1..],&[64,128,1]);f.result
}
@BEGIN@
#[test]fn actual_raw_probe_negotiates_nofs_construct_and_never_uses_legacy_begin(){
 let prefix=[0;64];for(query,expected,calls)in[(-38,-38,1),(1,-38,1),(0x535047330001,-11,2),(0x535047330001,123,2)]{
  *FACTS.lock().unwrap()=Facts{query,result:expected,calls:0};assert_eq!(begin(&prefix,128,1<<34),expected);assert_eq!(FACTS.lock().unwrap().calls,calls);
 }
}
'''.replace('@BEGIN@',begin)
    path=work/'raw-construct.rs';path.write_text(raw);binary=work/'raw-construct'
    subprocess.run(['rustc','+1.95.0','--edition=2024','--test',str(path),'-o',str(binary)],check=True)
    subprocess.run([str(binary)],check=True)
    for name, code, expected in [('production', production, 0)] + [(name, code, 101) for name, code in mutants]:
        assert code != production or name == 'production', name
        rust, binary = work / (name + '.rs'), work / name
        rust.write_text(code)
        subprocess.run(['rustc', '--edition=2024', '--test', str(rust), '-o', str(binary)], check=True)
        result = subprocess.run([str(binary)], text=True, capture_output=True)
        print(name + ':\n' + result.stdout + result.stderr, flush=True)
        assert result.returncode == expected, (name, result.returncode, expected)
        if expected:
            assert 'assertion' in result.stdout + result.stderr
