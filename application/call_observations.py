"""Attach bounded snapshot observations without changing canonical static facts."""
from dataclasses import replace
from shared.analysis import AdvancedLimit
from shared.runtime_state import BudgetExceeded
from shared.runtime_state.reader import read_evidence, bytes_at
from object_linking.object_context.index import AllocationIndex
from object_linking.frame_values import ObjectObservationIndex
from reconstruction.call_context.funcdata import recover_argument_metadata
from reconstruction.call_context.observations import observe_frame, observe_metadata_frame, floating_registers


class ObservationReadError(ValueError):
    def __init__(self, evidence):
        self.evidence = evidence
        super().__init__('not_collected: '+str(evidence.get('gaps')))


def _observation_frames(goroutines):
    frames = []
    if goroutines:
        for g in goroutines.goroutines:
            if g.context is None: continue
            for frame in g.frames:
                fn = frame.function or {}; key = (fn.get('module_address'), fn.get('index'))
                frames.append((key, g, frame))
    return frames


def attach_call_observations(session, ir_reports, flow, report, *, goroutines, objects=None):
    """A missing static report still permits metadata-only frame observations.

    Supplied reports must belong to this session. Current bytes never enter the
    static solver or its signatures; older frames never receive live registers.
    """
    signatures = None if report is None else report.signatures
    if (report is not None and (report.session_token != session.token or signatures is None
            or signatures.session_token != session.token)
            or any(ir.session_token != session.token for ir in ir_reports)):
        raise ValueError('observation session/identity mismatch')
    if not goroutines:
        return report.observations if report else dict(status='unavailable', items=[], issues=['goroutines_unavailable'])
    catalog = session.get_catalog(); work = session.advanced_budget.stage('observations')
    result = dict(status='complete' if goroutines.complete and (objects is None or objects.complete) else 'partial',
        items=[], goroutines_complete=goroutines.complete, objects_complete=None if objects is None else objects.complete, issues=[])
    if report is not None: report.observations = result
    allocations = AllocationIndex(session.get_heap()) if objects is not None else None
    link = ObjectObservationIndex(allocations.locate_target if allocations else lambda a:dict(status='not_requested'),
        [] if objects is None else objects.views, [] if objects is None else objects.edges)
    irs = {x.identity:x for x in ir_reports}; modules = {m.address:m for m in catalog.modules}
    calls = {(tuple(c.caller), c.address):c for c in flow.calls} if flow else {}
    frames = _observation_frames(goroutines)
    settings = getattr(session, 'settings', None)
    all_frames = report is None or getattr(settings, 'observe_cached_runtime', False)
    schedule = session.cached_result('advanced_schedule') if hasattr(session, 'cached_result') else None
    priorities = {key:i for i,key in enumerate(schedule or ())}
    frames.sort(key=lambda item:(priorities.get(item[0],len(priorities)), item[1].address, item[2].index))
    for key, g, frame in frames:
        if key not in catalog.entries or not all_frames and key not in irs: continue
        entry = catalog.entries[key]; module = modules.get(key[0])
        df = None if report is None else report.dataflow_reports.get(key)
        account = work.for_function(key) if not session.advanced_budget.allocated or key in priorities else work
        try:
            account.take('call_observations')
            gc_pc = frame.raw_pc if frame.raw_pc == entry.function['entry_pc'] else frame.raw_pc-1
            metadata = recover_argument_metadata(session.memory, entry.function, module, frame.symbol_pc,
                profile=session.profile, budget=session.runtime_budget, work=account, gc_pc=gc_pc) if module else dict(status='unavailable')
            def read(address, size):
                if size <= 0 or g.stack_lo is None or g.stack_hi is None or not g.stack_lo <= address or address+size > g.stack_hi:
                    raise ValueError('observation_outside_validated_goroutine_stack')
                evidence = read_evidence(session.memory, address, size, budget=session.runtime_budget)
                raw = bytes_at(evidence, address, size)
                if raw is None: raise ObservationReadError(evidence.to_dict())
                return raw, evidence.to_dict()
            call = calls.get((key, frame.raw_pc)); callee = {} if call is None else call.callee or {}
            callee_signature = signatures.records.get((callee.get('module_address'),callee.get('index'))) if signatures and call and call.target_kind == 'entry' and call.status == 'resolved' else None
            context = g.context
            threads = [t for t in session.memory.threads if t.tid == context.tid] if frame.index == 0 and context.source == 'registers' else []
            if len(threads) == 1:
                fp = floating_registers(threads[0].fp_registers)
                if fp:
                    context = replace(context, evidence=dict(context.evidence,
                        registers=dict(context.evidence.get('registers', {}), **fp),
                        fp_register_evidence=dict(kind='NT_FPREGSET', tid=threads[0].tid,
                            format='linux-amd64-fxsave', bytes_hex=threads[0].fp_registers.hex())))
            if key in irs and df is not None:
                row = observe_frame(irs[key], df, signatures.records.get(key), frame, context, metadata, read=read,
                    allocation_lookup=link.lookup, views=[], budget=account, session_token=session.token,
                    call_signature=callee_signature, object_index=link)
            else:
                row = observe_metadata_frame(key, frame, context, metadata, read=read, object_index=link,
                    budget=account, session_token=session.token)
            row.update(goid=g.goid, g_address=g.address, session_token=session.token, function=entry.function.get('name'))
        except (AdvancedLimit, BudgetExceeded) as exc:
            row = dict(identity=list(key), frame_index=frame.index, raw_pc=frame.raw_pc, symbol_pc=frame.symbol_pc,
                goid=g.goid, g_address=g.address, session_token=session.token, status='partial',
                values=[], local_candidates=[], machine_values=[], issues=[str(exc)], function=entry.function.get('name'))
            result['issues'].append(str(exc))
        row['id'] = f'g{g.address:x}:f{frame.index}:pc{frame.raw_pc:x}'
        for group in ('values', 'local_candidates', 'machine_values'):
            for i, value in enumerate(row[group]): value['id'] = row['id']+':'+group+':'+str(i)
        result['items'].append(row)
        if row['status'] != 'valid': result['status'] = 'partial'
    result['counts'] = dict(frames=len(result['items']), **{group:sum(len(r[group]) for r in result['items'])
        for group in ('values', 'local_candidates', 'machine_values')})
    if objects is not None:
        result['typed_views'] = [v.to_dict() for v in objects.views]
        result['object_edges'] = [e.to_dict() for e in objects.edges]
    return result
