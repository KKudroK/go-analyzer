"""Snapshot candidates belong to one physical frame, PC and analysis session."""
from shared.analysis import AdvancedLimit
from shared.runtime_state import BudgetExceeded
from object_linking.frame_values import ObjectObservationIndex
from .snapshot_values import metadata_values, machine_values, finish_observation

def floating_registers(raw):
    # Linux x86-64 NT_FPREGSET: 512-byte FXSAVE-compatible user_fpregs_struct.
    if raw is None or len(raw)!=512:return {}
    return {'xmm'+str(i):int.from_bytes(raw[160+16*i:176+16*i],'little') for i in range(16)}

def unchanged_input(df,value_id,register,seen=None):
    """A copy/phi chain with exactly one entry register root, no arithmetic."""
    active=set();roots=set();valid=True
    def visit(ident):
        nonlocal valid
        if ident in active:return
        active.add(ident);v=df.values.get(ident,{})
        if v.get('kind')=='entry':roots.add((v.get('detail') or {}).get('machine_register'))
        elif v.get('kind') in ('definition','phi'):
            for i in v.get('operands',[]):visit(i)
        elif v.get('kind')=='load' and (v.get('detail') or {}).get('passthrough'):visit(v['detail']['passthrough'])
        else:valid=False
    visit(value_id);return valid and roots=={register}

def link_object(value,component,lookup,views):
    if not component.get('pointer'):return None
    return ObjectObservationIndex(lookup,views).resolve(value,target_type=component.get('target_type'))

def observe_frame(ir,df,signature,frame,context,metadata,*,read,allocation_lookup,views,budget,session_token,call_signature=None,object_index=None):
    if ir.session_token!=session_token or df.session_token!=session_token or ir.identity!=df.identity:raise ValueError('observation session/identity mismatch')
    if signature is not None and signature.identity!=ir.identity:raise ValueError('signature function mismatch')
    result=dict(identity=list(ir.identity),revision=df.revision,frame_index=frame.index,raw_pc=frame.raw_pc,
        symbol_pc=frame.symbol_pc,sp=frame.sp,context_source=context.source,tid=context.tid,status='valid',
        values=[],local_candidates=[],machine_values=[],issues=[],metadata=metadata,execution_history=False,source_variable_names=False,
        context_evidence=context.evidence if frame.index==0 else {'registers_available':False})
    link=object_index or ObjectObservationIndex(allocation_lookup,views)
    instructions={i.pc:i for i in ir.instructions};ins=instructions.get(frame.raw_pc)
    regs=context.evidence.get('registers',{})
    hardware=(frame.index==0 and frame.status=='valid' and context.status=='valid' and context.source=='registers'
        and context.raw_pc==frame.raw_pc==regs.get('rip') and context.sp==frame.sp==regs.get('rsp') and ins is not None)
    result['hardware_registers_available']=hardware
    returning=hardware and any(e.kind=='return' for e in ins.effects)
    calling=hardware and any(e.kind=='call' for e in ins.effects)
    active=call_signature if calling else signature
    available=(active is not None and active.status in ('associated','assumed') and active.layout is not None and active.layout.complete)
    def add(row,component,storage,*,value=None,role=None,basis=None):
        budget.take('call_observations')
        item=dict(role=role or row['role'],index=row['index'],component=component.get('path',''),type=row['type'],storage=storage,
            status='observed',basis=basis,signature_status=active.status if active else 'unavailable',object=None,
            size=component.get('size',row['size']))
        if value is None:
            size=component.get('size',row['size']);address=storage['address']
            try:
                if size>256:raise ValueError('observation_value_size_limit')
                data,evidence=read(address,size);item['read_evidence']=evidence
                if len(data)!=size:raise ValueError('partial_memory_read')
                value=int.from_bytes(data,'little');item['bytes_hex']=data.hex()
            except (ValueError,OSError) as exc:
                item.update(status='unavailable',reason=str(exc))
                if hasattr(exc,'evidence'):item['read_evidence']=exc.evidence
        item['value']=value
        if value is not None and component.get('pointer'):
            item['object']=link.resolve(value,target_type=component.get('target_type'),budget=budget)
            item['pointer_evidence']=dict(kind='ABI_signature_component',status=active.status)
            if active.status=='assumed':
                item['object'].update(pointer_proven=False,source_type_status='assumed_signature')
        result['values'].append(item)
    try:
        if available:
            rows=active.layout.results if returning else active.layout.arguments
            entry=frame.raw_pc==ir.function['entry_pc']
            state=df.observed_states.get(frame.raw_pc,{}) if df.status.convergence else {}
            live_slots=metadata.get('arg_info',{}).get('slots',[]) if metadata.get('arg_live',{}).get('status')=='valid' else []
            for row in rows:
                if row['storage']=='registers':
                    for c in row['components']:
                        name=c['register'];value=regs.get(name)
                        identity=(entry or calling or returning or unchanged_input(df,state.get('registers',{}).get(name),name))
                        if hardware and identity and value is not None:
                            add(row,c,dict(kind='hardware_register',register=name),value=value&((1<<(8*c['size']))-1),
                                basis='exact_pc_register' if entry or calling or returning else 'entry_register_copy_proven_at_current_pc')
                        elif frame.status=='valid' and not calling and not returning and frame.return_slot is not None:
                            off=row.get('spill_offset',0)+c['offset']
                            if any(s['offset']==off and s['size']==c['size'] and s.get('live') is True for s in live_slots):
                                add(row,c,dict(kind='live_argument_spill',address=frame.return_slot+8+off),basis='compiler_liveness_current_spill; not_original_call_value')
                elif row['size']:
                    offset=row['stack_offset'];address=(frame.sp if calling else frame.return_slot+8 if frame.return_slot is not None else None)
                    proven=hardware and (entry or calling or returning) or any(s['offset']==offset and s['size']==row['size'] and s.get('live') is True for s in live_slots)
                    if frame.status=='valid' and address is not None and proven:
                        c=dict(size=row['size'],pointer=row['type']['kind']=='ptr',target_type=row['type'].get('target_type'))
                        add(row,c,dict(kind='stack_argument_or_result',address=address+offset),basis='current_stack_location; not_historical_value')
        metadata_values(result,frame,metadata,read=read,link=link,budget=budget)
        machine_values(result,df,frame,regs,hardware=hardware,read=read,link=link,budget=budget)
    except (AdvancedLimit,BudgetExceeded) as exc:result['issues'].append(str(exc))
    if not available:result['issues'].append('signature_unavailable_or_conflicting')
    return finish_observation(result,metadata)


def observe_metadata_frame(identity,frame,context,metadata,*,read,object_index,budget,session_token):
    result=dict(identity=list(identity),revision=None,frame_index=frame.index,raw_pc=frame.raw_pc,
        symbol_pc=frame.symbol_pc,sp=frame.sp,context_source=context.source,tid=context.tid,status='partial',
        values=[],local_candidates=[],machine_values=[],issues=['static_context_unavailable'],metadata=metadata,
        execution_history=False,source_variable_names=False,hardware_registers_available=False,
        context_evidence={'registers_available':False},session_token=session_token)
    try:metadata_values(result,frame,metadata,read=read,link=object_index,budget=budget)
    except (AdvancedLimit,BudgetExceeded) as exc:result['issues'].append(str(exc))
    return finish_observation(result,metadata)
