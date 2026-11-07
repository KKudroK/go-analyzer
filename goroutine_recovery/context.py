from runtime_state.reader import read_struct
from .models import ExecutionContext

def resolve_context(memory,g,pc_reports,*,profile,budget):
    if g.status!='valid':return ExecutionContext('unavailable',reason='g_record_'+g.status)
    if not g.active:return ExecutionContext('not_applicable',reason='inactive_g')
    if g.state_value not in (1,2,3,4,9):return ExecutionContext('unsupported',reason='transitional_g_state')
    if g.fields['asyncSafePoint']:return ExecutionContext('unsupported',reason='async_preemption_context')
    evidence={};tid=None
    if g.state_value==2:
        address=g.fields['m']
        if not address or address%8:return ExecutionContext('unavailable',reason='missing_m')
        if address+profile.structs['m']['size']>1<<64:
            return ExecutionContext('invalid',reason='m_range_overflow',evidence=dict(address=address,size=profile.structs['m']['size']))
        m,read=read_struct(memory,address,'m',profile=profile,budget=budget);evidence['m']=read.to_dict()
        if not read.complete:return ExecutionContext('unavailable',reason='missing_m_fields',evidence=evidence)
        if m['curg']!=g.address:return ExecutionContext('unsupported',reason='g_m_ownership_conflict',evidence=evidence)
        threads=[t for t in memory.threads if t.tid==m['procid']]
        if len(threads)!=1:return ExecutionContext('unavailable',reason='missing_or_ambiguous_tid',evidence=evidence)
        t=threads[0];regs=dict(t.registers);evidence['registers']=regs;tid=t.tid
        pc,sp,bp=regs.get('rip'),regs.get('rsp'),regs.get('rbp');kind='instruction';source='registers'
        if regs.get('r14') not in (None,g.address):
            return ExecutionContext('unsupported',reason='r14_g_mismatch',evidence=evidence)
    else:
        source='syscall' if g.state_value==3 else 'sched';kind='return'
        prefix='syscall' if source=='syscall' else 'sched_'
        pc,sp,bp=(g.fields[prefix+x] for x in ('pc','sp','bp'))
        evidence['g_address']=g.address
    if pc is None or sp is None:return ExecutionContext('unavailable',reason='missing_context_fields',evidence=evidence)
    mapping=memory.find_mapping(pc) if pc else None
    if not g.stack_lo<=sp<g.stack_hi or sp%8:
        return ExecutionContext('unsupported',reason='system_or_invalid_stack',evidence=evidence)
    if not mapping or not mapping.executable:return ExecutionContext('unsupported',reason='non_go_or_unmapped_pc',evidence=evidence)
    return ExecutionContext('valid',source,pc,sp,bp,kind,tid,evidence=evidence)
