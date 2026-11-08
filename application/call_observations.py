"""Attach snapshot ABI observations without changing canonical static facts."""
from dataclasses import replace
from shared.analysis import AdvancedLimit
from shared.runtime_state import BudgetExceeded
from shared.runtime_state.reader import read_evidence, bytes_at
from object_linking.object_context.index import AllocationIndex
from reconstruction.call_context.funcdata import recover_argument_metadata
from reconstruction.call_context.observations import observe_frame, floating_registers


def _observation_frames(goroutines):
    frames=[]
    if goroutines:
        for g in goroutines.goroutines:
            if g.context is None:continue
            for frame in g.frames:
                fn=frame.function or {};key=(fn.get('module_address'),fn.get('index'))
                frames.append((key,g,frame))
    return frames


def attach_call_observations(session, ir_reports, flow, report, *, goroutines, objects=None):
    """Replace and return report.observations using supplied runtime reports.

    Static IR, dataflow reports, signatures and their revisions are reused.
    This consumes the session observation/read budgets; it never runs a solver
    or recovers goroutines/objects. When objects are supplied, the session heap
    provides the same AllocationIndex as legacy call analysis.
    """
    signatures=report.signatures
    if (report.session_token!=session.token or signatures is None
            or signatures.session_token!=session.token
            or any(ir.session_token!=session.token for ir in ir_reports)):
        raise ValueError('observation session/identity mismatch')
    if not goroutines:return report.observations
    catalog=session.get_catalog();work=session.advanced_budget.stage('calls')
    frames=_observation_frames(goroutines)
    if goroutines:
        report.observations=dict(status='complete' if goroutines.complete and (objects is None or objects.complete) else 'partial',items=[],
            goroutines_complete=goroutines.complete,objects_complete=None if objects is None else objects.complete,issues=[])
        allocations=AllocationIndex(session.get_heap()) if objects is not None else None
        irs={x.identity:x for x in ir_reports};modules={m.address:m for m in catalog.modules}
        calls={(tuple(c.caller),c.address):c for c in flow.calls}
        for key,g,frame in frames:
            if key not in irs:continue
            entry=catalog.entries[key];module=modules.get(key[0]);df=report.dataflow_reports[key]
            try:
                work.take('call_observations')
                metadata=recover_argument_metadata(session.memory,entry.function,module,frame.symbol_pc,profile=session.profile,
                    budget=session.runtime_budget,work=work) if module else dict(status='unavailable')
                def read(address,size):
                    if size<=0 or g.stack_lo is None or g.stack_hi is None or not g.stack_lo<=address or address+size>g.stack_hi:
                        raise ValueError('observation_outside_validated_goroutine_stack')
                    evidence=read_evidence(session.memory,address,size,budget=session.runtime_budget);raw=bytes_at(evidence,address,size)
                    if raw is None:raise ValueError('not_collected: '+str(evidence.to_dict().get('gaps')))
                    return raw,evidence.to_dict()
                call=calls.get((key,frame.raw_pc));callee={} if call is None else call.callee or {}
                callee_signature=signatures.records.get((callee.get('module_address'),callee.get('index'))) if call and call.target_kind=='entry' and call.status=='resolved' else None
                context=g.context
                threads=[t for t in session.memory.threads if t.tid==context.tid] if frame.index==0 and context.source=='registers' else []
                if len(threads)==1:
                    fp=floating_registers(threads[0].fp_registers)
                    if fp:context=replace(context,evidence=dict(context.evidence,registers=dict(context.evidence.get('registers',{}),**fp),
                        fp_register_evidence=dict(kind='NT_FPREGSET',tid=threads[0].tid,format='linux-amd64-fxsave',bytes_hex=threads[0].fp_registers.hex())))
                row=observe_frame(irs[key],df,signatures.records.get(key),frame,context,metadata,read=read,
                    allocation_lookup=allocations.locate_target if allocations else lambda a:dict(status='not_requested'),
                    views=[] if objects is None else objects.views,budget=work,session_token=session.token,call_signature=callee_signature)
                row.update(goid=g.goid,g_address=g.address,session_token=session.token)
                report.observations['items'].append(row)
                if row['status']!='valid':report.observations['status']='partial'
            except (AdvancedLimit,BudgetExceeded) as exc:
                report.observations['status']='partial';report.observations['issues'].append(str(exc));break
        if objects is not None:
            # Reuse current typed views without upgrading prior address-only context links.
            report.observations['typed_views']=[v.to_dict() for v in objects.views]
            report.observations['object_edges']=[e.to_dict() for e in objects.edges]
    return report.observations
