"""Additional global and register roots, preserving address-only provenance."""
from shared.runtime_state import BudgetExceeded
from shared.analysis import AdvancedLimit
from shared.runtime_state.reader import read_evidence,bytes_at
from object_linking.frame_values import ObjectObservationIndex
from .gcprog import decode_gc_program
from .models import ObjectLimit


class RootReadError(ValueError):
    def __init__(self,evidence):
        self.evidence=evidence
        super().__init__('root_bytes_not_collected')


def recover_roots(memory,modules,goroutines,allocations,views,edges,*,budget,work,context_links=(),typed_seeds=()):
    result=dict(status='complete',roots=[],issues=[],scope='snapshot_roots; not_source_names_or_reachability_census')
    index=ObjectObservationIndex(allocations.locate_target,views,edges)
    class MatchBudget:
        def take(self,kind,count=1):
            try:work.take('root_matches',count)
            except ObjectLimit as exc:raise AdvancedLimit(str(exc)) from exc
    matches=MatchBudget()
    def read(address,size):
        ev=read_evidence(memory,address,size,budget=budget);raw=bytes_at(ev,address,size)
        if raw is None:raise RootReadError(ev.to_dict())
        return raw,ev.to_dict()
    def add(ident,kind,value,source,**extra):
        if not value:return
        work.take('roots')
        obj=index.resolve(value,pointer=False,budget=matches)
        if obj.get('status')=='partial':
            result['status']='partial'
            if 'root_matches_limit' not in result['issues']:result['issues'].append('root_matches_limit')
        result['roots'].append(dict(id=ident,kind=kind,target_address=value,source=source,
            object=obj,status='partial' if obj.get('status')=='partial' else 'linked' if obj.get('allocation',{}).get('status')=='occupied' else 'unresolved',
            historical_flow=False,**extra))
    def failed(kind,exc):
        row=dict(kind=kind,reason=str(exc))
        if hasattr(exc,'evidence'):row['read_evidence']=exc.evidence
        result['issues'].append(row);result['status']='partial'
    for module in modules:
        if module.status!='valid':
            failed('module',ValueError('module_not_validated'));continue
        for name in ('data','bss'):
            evidence=[]
            try:
                lo,hi,program=(module.module.scalar(k) for k in (name,'e'+name,'gc'+name))
                if lo is None or hi is None or not 0<=lo<=hi<1<<64 or lo%8:raise ValueError('invalid_global_region')
                if lo==hi:continue
                if not program:raise ValueError('global_gc_program_unavailable')
                def program_read(a,n):
                    raw,ev=read(a,n);evidence.append(ev);return raw
                bits=decode_gc_program(program_read,program,max_bits=(hi-lo)//8,work=work)
                result.setdefault('global_programs',[]).append(dict(id=f'{module.address:x}:{name}',module_address=module.address,
                    region=name,start=lo,end=hi,address=program,bits=len(bits),read_evidence=evidence))
                for i,bit in enumerate(bits):
                    if not bit:continue
                    address=lo+i*8
                    try:
                        raw,ev=read(address,8)
                        add(f'global:{module.address:x}:{name}:{address:x}','global',int.from_bytes(raw,'little'),
                            dict(module_address=module.address,region=name,address=address,
                                pointer_basis='global_GC_program_location; module_activity_unproven'),read_evidence=ev,
                            program_reference=f'{module.address:x}:{name}')
                    except RootReadError as exc:failed('global_slot',exc)
            except (ValueError,BudgetExceeded,ObjectLimit) as exc:failed('global_'+name,exc)
    threads={}
    for thread in memory.threads:threads.setdefault(thread.tid,[]).append(thread)
    for g in getattr(goroutines,'goroutines',()):
        ctx=g.context
        if ctx is None or ctx.status!='valid' or ctx.source!='registers':continue
        found=threads.get(ctx.tid,[])
        if len(found)!=1:continue
        regs=found[0].registers
        if regs.get('rip')!=ctx.raw_pc or regs.get('rsp')!=ctx.sp or regs.get('r14')!=g.address:continue
        try:
            for name in ('rax','rbx','rcx','rdx','rsi','rdi','r8','r9','r10','r11','r12','r13','r15'):
                if name not in regs:continue
                add(f'register:{ctx.tid}:{name}','register',regs[name],dict(tid=ctx.tid,register=name,raw_pc=ctx.raw_pc,
                    goroutine_address=g.address,goid=g.goid,basis='exact_PT_NOTE_context; machine_word_candidate'))
        except (ObjectLimit,BudgetExceeded) as exc:failed('register',exc)
    byid={v.id:v for v in views}
    try:
        for ident in typed_seeds:
            v=byid.get(ident)
            if v:add('allocation:'+ident,'allocation',v.view.address,dict(view_id=ident,basis=v.view.type_basis))
        for row in context_links:
            add(f'stack:{row.goroutine_address:x}:{row.frame_index}:{row.stack_address:x}','stack',row.target_address,
                dict(goroutine_address=row.goroutine_address,goid=row.goid,frame_index=row.frame_index,
                     address=row.stack_address,basis=row.basis))
    except (ObjectLimit,BudgetExceeded) as exc:failed('existing_roots',exc)
    if not modules or goroutines is None or not goroutines.complete:result['status']='partial'
    result['counts']={k:sum(r['kind']==k for r in result['roots']) for k in ('global','register','stack','allocation')}
    result['usage']=work.summary()
    return result
