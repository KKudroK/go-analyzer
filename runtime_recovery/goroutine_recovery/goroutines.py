from shared.runtime_state.reader import read_struct,integer
from .models import GoroutineRecord

def parse_g(memory,address,*,profile,budget):
    size=profile.structs['g']['size']
    if not 0<=address<address+size<=1<<64:
        return GoroutineRecord(address,'invalid',{},dict(address=address,size=size,reason='address_overflow'),issues=['g_range_overflow'])
    fields,read=read_struct(memory,address,'g',profile=profile,budget=budget)
    # Decode composite stack/gobuf as individual words, not a guessed struct cast.
    for name,off in [('stack_lo',0),('stack_hi',8)]:fields[name]=integer(read,address+off,8)
    for name,f in profile.structs['gobuf']['fields'].items():
        fields['sched_'+name]=integer(read,address+profile.structs['g']['fields']['sched']['offset']+f['offset'],f['size'])
    fields.pop('stack');fields.pop('sched')
    g=GoroutineRecord(address,'valid' if read.complete else 'partial',fields,read.to_dict())
    g.goid=fields['goid'];g.stack_lo,g.stack_hi=fields['stack_lo'],fields['stack_hi']
    raw=fields['atomicstatus']
    if raw is None:return g
    mask=profile.constants['g_scan'];state=raw & ~mask
    g.state_value=state;g.state=profile.constants['g_states'].get(str(state))
    if g.state is None or raw&mask and state not in profile.constants['g_scan_states']:
        g.status='invalid';g.issues.append('invalid_g_state');return g
    g.active=state not in (0,6,11)
    if g.active:
        lo,hi=g.stack_lo,g.stack_hi
        if g.goid==0:g.status='invalid';g.issues.append('zero_active_goid')
        if lo is not None and hi is not None:
            if lo==0 or lo%8 or hi%8 or not lo<hi or not memory.is_mapped(lo,hi-lo):
                g.status='invalid';g.issues.append('invalid_live_stack')
            else:g.stack_captured=memory.is_captured(lo,hi-lo)
    return g
