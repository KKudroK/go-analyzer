"""Glue only session-owned sources to static summaries and optional observations."""
import json
from application.call_observations import attach_call_observations, _observation_frames
from object_linking.object_context.index import TypeIndex
from shared.runtime_state import BudgetExceeded
from shared.runtime_state.profiles import supports_go_version
from shared.runtime_state.reader import read_evidence,bytes_at
from reconstruction.call_context.signatures import resolve_signatures,inferred_abi
from reconstruction.call_context.summaries import solve_program
from reconstruction.call_context.runtime_models import registry,verified_model,MemoryModel,RetryModel,validate_retry

def runtime_models(session,flow):
    catalog=session.get_catalog();info=session.get_build_info();spec=registry();verified={};result={}
    targets={tuple((c.callee or {}).get(k) for k in ('module_address','index')) for c in flow.calls}
    # A noctxt trampoline also requires the separately verified morestack target.
    targets.update(k for k,e in catalog.entries.items() if e.function.get('name')=='runtime.morestack')
    for key in targets:
        entry=catalog.entries.get(key)
        if not entry or key in catalog.ambiguous:continue
        fn=entry.function;name=fn.get('name');model=spec['models'].get(name);build=info.for_module(entry.module_address)
        if not model or not build or not supports_go_version(build.get('go_version')):continue
        ranges=fn.get('code_ranges',[])
        if len(ranges)!=1 or ranges[0][1]-ranges[0][0]!=model['length'] or fn.get('status')!='valid':continue
        try:
            evidence=read_evidence(session.memory,fn['entry_pc'],model['length'],budget=session.runtime_budget)
            raw=bytes_at(evidence,fn['entry_pc'],model['length'])
            proof=None if raw is None else verified_model(name,raw,build['go_version'],True,spec)
            if proof:verified[key]=(proof,raw,evidence.to_dict())
        except (BudgetExceeded,ValueError):continue
    flows={f.key:f for f in flow.functions}
    for call in flow.calls:
        caller=tuple(call.caller);target=call.callee or {};key=(target.get('module_address'),target.get('index'))
        if key not in verified or call.target_kind!='entry' or call.status!='resolved' or call.boundary_status not in ('verified','not_decoded'):continue
        proof,raw,evidence=verified[key];proof=dict(proof,identity=list(key),entry_pc=target['entry_pc'],read_evidence=evidence,session_token=session.token)
        if proof['kind']=='morestack_retry':
            if 'noctxt' in proof['name']:
                # Compiler trampoline is xor edx,edx; jmp morestack. Check its destination.
                if raw[:6]!=b'\xba\x00\x00\x00\x00\xe9':continue
                destination=target['entry_pc']+10+int.from_bytes(raw[6:10],'little',signed=True)
                matches=[k for k,(p,_,_) in verified.items() if p['name']=='runtime.morestack' and catalog.entries[k].function['entry_pc']==destination]
                if len(matches)!=1:continue
                proof['morestack_identity']=list(matches[0])
            caller_flow=flows.get(caller)
            pattern=None if caller_flow is None else validate_retry(caller_flow.instructions,call.address,caller_flow.function['entry_pc'])
            if pattern is None:continue
            model=RetryModel(dict(proof,pattern=pattern))
        else:model=MemoryModel(proof['kind'],proof)
        result.setdefault(caller,{})[call.address]=model
    return result

def analyze_calls(session,ir_reports,flow):
    from object_linking.object_context import recover_object_context
    catalog=session.get_catalog();work=session.advanced_budget.stage('calls');objects=None;goroutines=None
    if session.settings.with_objects:
        objects=recover_object_context(session.memory,profile=session.profile,session=session)
        goroutines=session.get_goroutines()
    elif session.settings.with_goroutines:goroutines=session.get_goroutines()
    if session.settings.observe_cached_runtime:
        if goroutines is None:goroutines=session.cached_result('goroutines')
        if objects is None:objects=session.cached_result('object_context')
    types=TypeIndex([r for tr in session.get_types() for r in tr.records])
    hints=None if session.settings.signature_hints_json is None else json.loads(session.settings.signature_hints_json)
    signatures=session.memo('call_signatures',lambda:resolve_signatures(catalog,types,session.evidence,
        views=() if objects is None else objects.views,hints=hints,budget=work))
    abi_functions={k for k,e in catalog.entries.items() if inferred_abi(e,'machine_metadata')=='go_internal' and k not in catalog.ambiguous}
    abi_functions.update(k for k,s in signatures.records.items() if s.status in ('assumed','associated') and s.abi=='go_internal' and s.layout and s.layout.complete)
    observed={}
    for key,g,frame in _observation_frames(goroutines):
        observed.setdefault(key,set()).add(frame.raw_pc)
    report=solve_program(ir_reports,[c.to_dict() for c in flow.calls],signatures,abi_functions=abi_functions,
        budget=work,models=runtime_models(session,flow),observed_pcs=observed)
    if signatures.issues:report.issues.append('signature_recovery_partial')
    attach_call_observations(session,ir_reports,flow,report,goroutines=goroutines,objects=objects)
    # Call-site role annotations depend on an actual exact target binding.
    for call in report.call_context:
        source=next((c for c in flow.calls if c.caller==call['identity'] and c.address==call['pc']),None)
        target={} if source is None else source.callee or {};sig=signatures.records.get((target.get('module_address'),target.get('index')))
        if sig and source.target_kind=='entry' and source.status=='resolved' and sig.layout and sig.layout.complete:
            call.update(roles='signature_layout',signature_identity=list(sig.identity),signature_status=sig.status,layout=sig.layout.to_dict())
    return report
