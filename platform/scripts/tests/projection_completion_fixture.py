"""Explicit completion as retained J1 logd output, optionally split."""
def completion(boot,after=0,through=0,pid=3,sequence=100,receipt_pid=None,split=False):
 if through==0:return b''
 line=f'LOGD PROJECTED boot={boot} collector_pid={pid if receipt_pid is None else receipt_pid} recovered_start={after} attempted_through={through}\n'
 pieces=[line[:45],line[45:]] if split else [line]
 return b''.join((f'J1 {boot} {sequence+i} 0 6 service.logd 0 0 pid={pid} stream=stdout '+text.replace('\n','\\x0a')+'\n').encode() for i,text in enumerate(pieces))
