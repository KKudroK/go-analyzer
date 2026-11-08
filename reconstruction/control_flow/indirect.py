"""Evidence-backed indirect targets; snapshot values never enter the static solver."""
from collections import defaultdict
from shared.runtime_state import BudgetExceeded
from shared.runtime_state.reader import read_evidence,bytes_at
from .calls import FunctionIndex,InstructionIndex

REGISTERS=frozenset(('rax','rbx','rcx','rdx','rsi','rdi','rsp','rbp','r8','r9','r10','r11','r12','r13','r14','r15'))


def recover_indirect_calls(memory,flow,function_reports,*,interprocedural=None,goroutines=None,views=(),budget,max_sites=20000,max_checks=100000):
    for v in (max_sites,max_checks):
        if type(v) is not int or not 1<=v<=1000000:raise ValueError('invalid indirect work limit')
    result=dict(status='complete',records=[],issues=[],scope='possible_static_or_current_snapshot_target; not_execution_history',
        snapshot_values_used_in_static_analysis=False)
    result['upstream']=dict(code=getattr(flow,'completion',{}).get('processing',True),source=getattr(flow,'completion',{}).get('source',True),goroutines=goroutines is not None and goroutines.complete)
    for name,complete in result['upstream'].items():
        if not complete:result['issues'].append('upstream_'+name+'_partial');result['status']='partial'
    index=FunctionIndex(function_reports)
    decoded={f.key:InstructionIndex(f) for f in flow.functions if f.anchor_status!='rejected'}
    static=defaultdict(list)
    if interprocedural is not None and interprocedural.converged:
        for row in interprocedural.call_context:
            key=tuple(row['identity']);df=interprocedural.dataflow_reports.get(key)
            if (df is not None and df.status.processing and df.status.convergence is True
                and df.revision==row.get('revision')==interprocedural.revision
                and df.session_token==interprocedural.session_token):
                static[key,row['pc']].append(row)
    else:result['issues'].append('static_targets_unavailable');result['status']='partial'
    contexts=defaultdict(list);threads=defaultdict(list)
    for t in memory.threads:threads[t.tid].append(t)
    for g in getattr(goroutines,'goroutines',()):
        ctx=g.context
        if not ctx or ctx.status!='valid' or ctx.source!='registers' or len(threads[ctx.tid])!=1:continue
        regs=threads[ctx.tid][0].registers
        if regs.get('rip')!=ctx.raw_pc or regs.get('rsp')!=ctx.sp or regs.get('r14')!=g.address:continue
        contexts[ctx.raw_pc].append((g,ctx,regs))
    # Index typed funcval and itab slots only; matching code addresses alone is
    # not enough to claim an interface/closure call.
    slots=defaultdict(list)
    for view in views:
        if view.status!='valid' or not isinstance(view.value,dict):continue
        v=view.value
        if view.kind=='func' and v.get('funcval_address') and v.get('code_address'):
            slots[v['funcval_address'],v['code_address']].append(dict(view_id=view.id,kind='funcval_code_word'))
        if view.kind=='interface':
            for method in v.get('methods',[]):
                if method.get('status')=='valid':slots[method['slot_address'],method['code_address']].append(dict(view_id=view.id,kind='itab_method_slot',method=method['name']))
    checks=0
    def target(value,proof):
        row=dict(target=value,status='rejected',reason=None,**proof)
        if type(value) is not int or not 0<value<1<<64:row['reason']='invalid_target';return row
        owner,reason=index.lookup(value)
        if owner is None:row['reason']=reason;return row
        row['callee']=owner
        if owner['entry_pc']!=value:row['reason']='target_not_function_entry';return row
        if owner['anchor_basis']!='consistent':row['reason']='target_anchor_unverified';return row
        mapping=memory.find_mapping(value)
        if mapping is None or not mapping.executable:row['reason']='target_not_executable';return row
        ins=decoded.get((owner['module_address'],owner['index']))
        boundary=ins.boundary(value) if ins else 'not_decoded';row['boundary_status']=boundary
        if boundary!='verified':row.update(status='unavailable',reason='target_boundary_'+boundary);return row
        row.update(status='resolved',reason=None);return row
    def observed(ins,g,ctx,regs):
        evidence=dict(basis='exact_PT_NOTE_at_call_instruction',tid=ctx.tid,goid=g.goid,goroutine_address=g.address,
            raw_pc=ctx.raw_pc,registers={k:regs[k] for k in ('rip','rsp','r14')},operand=ins.operands[0])
        operand=ins.operands[0]
        def reg(name):
            if name=='rip':return ins.end
            if name not in REGISTERS or name not in regs:raise ValueError('operand_register_unavailable')
            evidence['registers'][name]=regs[name];return regs[name]
        try:
            if operand.get('size')!=8:raise ValueError('unsupported_operand_width')
            if operand['kind']=='register':value=reg(operand['register'])
            elif operand['kind']=='memory':
                mem=operand['memory']
                if mem.get('segment') or mem.get('scale',1) not in (1,2,4,8):raise ValueError('unsupported_address_expression')
                address=mem.get('displacement',0)+(reg(mem['base']) if mem.get('base') else 0)+(reg(mem['index'])*mem.get('scale',1) if mem.get('index') else 0)
                if not 0<=address<address+8<=1<<64:raise ValueError('operand_address_overflow')
                evidence['storage_address']=address
                read=read_evidence(memory,address,8,budget=budget);evidence['read_evidence']=read.to_dict()
                raw=bytes_at(read,address,8)
                if raw is None:raise ValueError('call_operand_not_collected')
                value=int.from_bytes(raw,'little')
                evidence['typed_slot_evidence']=slots.get((address,value),[])
            else:raise ValueError('unsupported_call_operand')
            return target(value,evidence)
        except (ValueError,BudgetExceeded) as exc:return dict(target=None,status='unavailable',reason=str(exc),**evidence)
    for call in flow.calls:
        if call.form!='indirect' or call.kind!='call':continue
        if len(result['records'])>=max_sites:result['status']='partial';result['issues'].append('indirect_sites_limit');break
        key=tuple(call.caller);source=decoded.get(key);ins=None if source is None else source.by_address.get(call.address)
        row=dict(caller=list(key),pc=call.address,static_target=None,observed_targets=[],status='unresolved',issues=[])
        result['records'].append(row)
        owner,_=index.lookup(call.address)
        if (owner is None or (owner['module_address'],owner['index'])!=key or owner['anchor_basis']!='consistent'
                or ins is None or ins.control!='call' or not ins.operands):
            row['issues'].append('call_instruction_unverified');continue
        facts=static.get((key,call.address),[])
        row['static_status']='available' if len(facts)==1 else 'unavailable'
        if not facts:
            row['issues'].append('static_facts_unavailable');result['status']='partial'
        if len(facts)==1 and type(facts[0].get('target',{}).get('constant')) is int:
            fact=facts[0]
            row['static_target']=target(fact['target']['constant'],dict(basis='converged_SSA_constant',revision=fact['revision'],ssa_value=fact['target'].get('value'),evidence=fact.get('evidence')))
        elif len(facts)>1:row['issues'].append('ambiguous_static_call_facts')
        for g,ctx,regs in contexts.get(call.address,[]):
            if checks>=max_checks:row['issues'].append('indirect_observations_limit');result['status']='partial';break
            checks+=1;row['observed_targets'].append(observed(ins,g,ctx,regs))
        proofs=([row['static_target']] if row['static_target'] else [])+row['observed_targets']
        targets={p['target'] for p in proofs if p['status']=='resolved'}
        fixed=row['static_target']
        disagreement=fixed and fixed['status']=='resolved' and any(type(p.get('target')) is int and p['target']!=fixed['target'] for p in row['observed_targets'])
        if disagreement:row['status']='conflict'
        elif len(targets)>1:row['status']='observed_multiple_targets'
        elif row['static_target'] and row['static_target']['status']=='resolved':row['status']='resolved_static'
        elif targets:row['status']='observed_target'
        if any(p['status']=='unavailable' for p in proofs):result['status']='partial'
    result['counts']={k:sum(r['status']==k for r in result['records']) for k in ('resolved_static','observed_target','observed_multiple_targets','conflict','unresolved')}
    result['usage']=dict(sites=len(result['records']),observations=checks,max_sites=max_sites,max_checks=max_checks)
    return result
