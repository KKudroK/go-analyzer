"""Snapshot candidates belong to one physical frame, PC and analysis session."""
from code_analysis.models import AdvancedLimit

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
    if value==0:return dict(status='nil')
    allocation=lookup(value)
    if allocation.get('status')!='occupied':return dict(status='unavailable',allocation=allocation)
    target=component.get('target_type')
    matches=[v for v in views if v.view.address==value and v.view.type_address==target and v.status=='valid'] if target else []
    return dict(status='typed_view_match' if len(matches)==1 else 'address_only',address=value,allocation=allocation,
        target_type=target,views=[v.id for v in matches],basis='current_snapshot_address_and_independent_typed_view',historical_flow=False)

def observe_frame(ir,df,signature,frame,context,metadata,*,read,allocation_lookup,views,budget,session_token,call_signature=None):
    if ir.session_token!=session_token or df.session_token!=session_token or ir.identity!=df.identity:raise ValueError('observation session/identity mismatch')
    if signature is not None and signature.identity!=ir.identity:raise ValueError('signature function mismatch')
    result=dict(identity=list(ir.identity),revision=df.revision,frame_index=frame.index,raw_pc=frame.raw_pc,
        symbol_pc=frame.symbol_pc,sp=frame.sp,context_source=context.source,tid=context.tid,status='valid',
        values=[],local_candidates=[],issues=[],metadata=metadata,execution_history=False,source_variable_names=False,
        context_evidence=context.evidence if frame.index==0 else {'registers_available':False})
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
            status='observed',basis=basis,signature_status=active.status if active else 'unavailable',object=None)
        if value is None:
            size=component.get('size',row['size']);address=storage['address']
            try:
                if size>256:raise ValueError('observation_value_size_limit')
                data,evidence=read(address,size);item['read_evidence']=evidence
                if len(data)!=size:raise ValueError('partial_memory_read')
                value=int.from_bytes(data,'little');item['bytes_hex']=data.hex()
            except (ValueError,OSError) as exc:item.update(status='unavailable',reason=str(exc))
        item['value']=value
        if value is not None:item['object']=link_object(value,component,allocation_lookup,views)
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
        # GC maps locate possible pointer words; they do not provide local types/names.
        if frame.status=='valid' and frame.return_slot is not None:
            argp=frame.return_slot+8
            varp=frame.return_slot-8 if frame.return_slot>frame.sp else frame.return_slot
            locations=[]
            for key,origin in (('args_pointer_map',argp),('locals_pointer_map',None)):
                data=metadata.get(key,{})
                if data.get('status')!='valid':continue
                start=origin if origin is not None else varp-data['bits']*8
                locations.extend((start+off,key) for off in data['pointer_offsets'])
            for obj in metadata.get('stack_objects',{}).get('records',[]):
                start=(varp if obj['origin']=='varp' else argp)+obj['offset']
                locations.extend((start+off,'stack_object_pointer') for off in obj['pointer_offsets'])
            for address,basis in dict.fromkeys(locations):
                budget.take('call_observations');item=dict(address=address,role='local_or_argument_pointer_candidate',type=None,basis=basis,status='observed')
                try:
                    raw,evidence=read(address,8)
                    if len(raw)!=8:raise ValueError('partial_memory_read')
                    value=int.from_bytes(raw,'little');item.update(value=value,read_evidence=evidence,object=link_object(value,{'pointer':True},allocation_lookup,views))
                except (ValueError,OSError) as exc:item.update(status='unavailable',reason=str(exc))
                result['local_candidates'].append(item)
    except AdvancedLimit as exc:result['issues'].append(str(exc))
    if any(v['status']=='unavailable' for v in result['values']+result['local_candidates']) or result['issues']:result['status']='partial'
    if not available:result['issues'].append('signature_unavailable_or_conflicting')
    return result
