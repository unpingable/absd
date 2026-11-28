#!/usr/bin/env python3
"""The named configuration selector shared with fsd/src/config.rs.
Raw filesystem trees stay raw; boot/configuration consumers explicitly resolve
this projection. Pending trials always boot their known-good predecessor.
"""
from dataclasses import dataclass, replace
import re
import struct
import release_record as rr

ROOT='/absd/config'
SELECTOR=ROOT+'/selector'
PATHS=('/etc/network.conf','/etc/sshd.conf','/ssh/authorized_keys','/etc/hostname')
NAMES=('network.conf','sshd.conf','authorized_keys','hostname')
MAX_FILE=4096
MAX_U64=(1<<64)-1
class Refused(ValueError): pass

def checksum(data):
    result=0xcbf29ce484222325
    for byte in data:result=((result^byte)*0x100000001b3)&MAX_U64
    return result

@dataclass(frozen=True)
class State:
    revision:int
    good:int
    previous:int
    pending:int
    next:int
    def valid(self):
        return (0<self.revision<=MAX_U64 and all(0<=v<=MAX_U64 for v in (self.good,self.previous,self.pending,self.next))
                and (self.good>0 or self.previous==self.pending==0)
                and self.next>max(self.good,self.previous,self.pending)
                and (not self.previous or self.previous!=self.good)
                and (not self.pending or self.pending not in (self.good,self.previous)))
    def encode(self):
        if not self.valid():raise Refused('invalid configuration selector identities')
        body=b'ABSDCF01'+struct.pack('<QQQQQ',self.revision,self.good,self.previous,self.pending,self.next)
        return body+struct.pack('<Q',checksum(body))
    @classmethod
    def decode(cls,data):
        if len(data)!=56 or data[:8]!=b'ABSDCF01' or checksum(data[:48])!=struct.unpack('<Q',data[48:])[0]:
            raise Refused('invalid configuration selector schema, length or checksum')
        state=cls(*struct.unpack('<QQQQQ',data[8:48]))
        if not state.valid():raise Refused('invalid configuration selector identities')
        return state

def generation_path(generation,index):return f'{ROOT}/g{generation:016x}/{NAMES[index]}'
def current(tree):return State.decode(tree[SELECTOR]) if SELECTOR in tree else None

def requires_reader(tree):
    marker=tree.get(rr.SELECTED)
    try:required=rr.parse_selection(marker)[1] if marker is not None else False
    except rr.Malformed:raise Refused('configuration reader fence: malformed selected marker') from None
    if SELECTOR in tree and not required:raise Refused('configuration reader fence missing for managed selector')
    return required

def refuse_destructive_replacement(tree, *, namespace):
    """Admit only positively validated legacy-unmanaged same-target inputs.
    This is a preflight, not a durable authorization: callers repeat it under
    their existing mutation lock before deleting or replacing the source.
    The complete observed namespace is mandatory: file-only trees omit empty
    directories. Fresh-target recovery copies are outside this contract.
    """
    from pathlib import PurePosixPath
    if namespace is None or any(path not in namespace for path in tree):
        raise Refused('configuration replacement namespace unavailable or incomplete')
    if any(str(parent) not in namespace for path in namespace
           for parent in PurePosixPath(path).parents if str(parent) != '/'):
        raise Refused('configuration replacement namespace omits parent directories')
    try:
        selected, _ = rr.parse_selection(tree.get(rr.SELECTED))
        state = current(tree)  # A corrupt store is unknown, never unmanaged.
        required = requires_reader(tree)
        record = rr.parse_record(tree.get(rr.tree_root(selected) + '/release'))
        if record['release'] != selected:
            raise Refused('selected release record identity mismatch')
    except rr.Malformed as error:
        raise Refused(f'configuration replacement state unknown: {error}') from None
    if required or state is not None or any(path == ROOT or path.startswith(ROOT + '/')
                                             for names in (tree, namespace) for path in names):
        raise Refused('configuration reader required or managed configuration state present: '
                      'same-target destructive replacement refused; retain current authority and use a fresh target')

def boot_view(tree):
    """Named logical aliases for the next boot; never follows a pending trial."""
    state=current(tree)
    requires_reader(tree)
    if state is None or not state.good:return dict(tree)
    output=dict(tree)
    for index,path in enumerate(PATHS):
        source=generation_path(state.good,index)
        data=tree.get(source)
        if not isinstance(data,bytes) or not 0<=len(data)<=MAX_FILE:raise Refused(f'incomplete configuration generation: {source}')
        output[path]=data
    return output

def terminal_files(files):return list(dict(files).items())
def unchanged_selector(tree,expected):
    if tree.get(SELECTOR)!=expected:raise Refused('configuration selector changed since the offline plan was read')

def offline_plan(tree,replacements):
    """One existing importer boot: reserve ID, stage files, switch LAST.
    This is scoped configuration selection, not atomicity for unrelated files.
    A prefix of an interrupted plan continues booting the old known-good config.
    """
    state=current(tree)
    requires_reader(tree)
    if state is None or not state.good or not any(path in PATHS for path,_ in replacements):return list(replacements)
    if state.pending:raise Refused('pending configuration trial: boot known-good recovery before offline reconfiguration')
    keep={state.good,state.previous,state.pending}
    present={int(match.group(1),16) for path in tree if (match:=re.match(r'^/absd/config/g([0-9a-f]{16})(?:/|$)',path))}
    if present-keep:raise Refused('incomplete prior configuration stage: boot known-good once to retire owned orphan generations')
    if state.next==MAX_U64 or state.revision>MAX_U64-2:raise Refused('configuration generation counter exhausted')
    chosen=state.next
    reserved=replace(state,revision=state.revision+1,pending=0,next=chosen+1)
    selected=State(state.revision+2,chosen,state.good,0,chosen+1)
    logical=boot_view(tree);logical.update(dict(replacements))
    staged=[]
    for index,path in enumerate(PATHS):
        data=logical[path]
        if not isinstance(data,bytes) or not 0<=len(data)<=MAX_FILE:raise Refused(f'configuration component outside bounds: {path}')
        staged.append((generation_path(chosen,index),data))
    passthrough=[entry for entry in replacements if entry[0] not in PATHS]
    return [(SELECTOR,reserved.encode()),*staged,*passthrough,(SELECTOR,selected.encode())]

def affected_names(files):
    """Physical names whose creation is part of this explicit import plan."""
    from pathlib import PurePosixPath
    output=set(dict(files))
    for path in list(output):output.update(str(parent) for parent in PurePosixPath(path).parents)
    return output
