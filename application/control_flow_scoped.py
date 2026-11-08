"""Optional scoped orchestration; legacy calls retain their original budgets."""
from dataclasses import replace
from shared.runtime_state import RuntimeBudget,RuntimeLimits
from application.analysis_scope.models import ScopeBudget,ScopeLimits
from application.analysis_scope.recovery import prepare_scope
from application.analysis_scope.expansion import expand_calls
from reconstruction.control_flow.models import ControlFlowReport
from reconstruction.control_flow.session import CodeSession
from reconstruction.control_flow.observations import attach_contexts


def recover_scoped(memory,module_addresses=None,*,profile,scope_request,scope_limits=None,
                   function_names=None,function_addresses=None,with_goroutines=False,allgs_address=None,
                   code_limits=None,metadata_limits=None,runtime_limits=None,graph_limits=None,session=None):
    request=replace(scope_request,function_names=tuple(scope_request.function_names)+tuple(function_names or ()),
                    function_addresses=tuple(scope_request.function_addresses)+tuple(function_addresses or ()))
    runtime=session.runtime_budget if session else RuntimeBudget(runtime_limits or RuntimeLimits());budget=session.scope_budget if session else ScopeBudget(scope_limits or ScopeLimits())
    scope=prepare_scope(memory,module_addresses,profile=profile,request=request,runtime_budget=runtime,
                        metadata_limits=metadata_limits,scope_budget=budget,
                        with_goroutines=with_goroutines,allgs_address=allgs_address,session=session)
    catalog=scope.catalog;selection=scope.selection
    result=ControlFlowReport(profile.id,catalog.process,{},dict(names=list(request.function_names),
        addresses=list(request.function_addresses)))
    result.analysis_scope=scope
    result.discovery=catalog.discovery
    result.sources=[dict(module_address=r.module_address,functions_complete=r.complete,
        pc_metadata_complete=bool(catalog.pc_reports.get(r.module_address) and catalog.pc_reports[r.module_address].complete),
        issues=r.issues) for r in catalog.function_reports]
    if scope.build_info.version_conflicts:
        result.issues.append('associated_go_version_conflict')
        selection.expansion_complete=False
        result.unprocessed_functions=[dict(identity=list(k),reason='unsupported_go_version') for k in selection.selected]
        selection.unprocessed.extend(result.unprocessed_functions)
        result.completion=dict(source=False,processing=False,cfg_closed=False,call_targets=False,observations='not_requested')
        result.usage=scope.usage
        return result
    decoder_session=session.get_code_session() if session else CodeSession(memory,catalog,runtime_budget=runtime,code_limits=code_limits,graph_limits=graph_limits)
    result.backend=decoder_session.detail.version
    expand_calls(selection,catalog=catalog,classifications=scope.classifications,request=request,
                 analyze_batch=decoder_session.analyze,scope_budget=budget)
    result.functions,result.calls=decoder_session.finalize()
    # Replace initial boundary observations with evidence after all decoded targets exist.
    updated={(tuple(c.caller),c.address):c for c in result.calls}
    for row in selection.boundary_calls:
        c=updated.get((tuple(row['caller']),row['callsite']))
        if c:
            row.update(boundary_status=c.boundary_status,status=c.status)
            if c.status=='conflict':row['validation_issue']=c.reason
    result.issues.extend(decoder_session.issues)
    result.unmatched_selectors=selection.unmatched
    result.unprocessed_functions=list(selection.unprocessed)
    result.completion=dict(source=catalog.complete,processing=(bool(result.functions) and not selection.unprocessed
        and not runtime.stops and not decoder_session.graph_budget.stops and all(f.processing_complete for f in result.functions)),
        cfg_closed=bool(result.functions) and all(f.cfg_closed for f in result.functions),
        call_targets=all(c.status=='resolved' for c in result.calls) and not decoder_session.graph_budget.stops,
        observations='not_requested',selection=scope.complete)
    if decoder_session.graph_budget.stops:selection.expansion_complete=False
    gs=scope.goroutines
    if gs is not None:
        result.goroutines=dict(complete=gs.complete,discovery_complete=gs.discovery_complete,
            enumeration_complete=gs.enumeration_complete,context_complete=gs.context_complete,
            unwind_complete=gs.unwind_complete,issues=gs.issues,scope=gs.scope,
            counts=dict(goroutines=len(gs.goroutines),frames=sum(len(g.frames) for g in gs.goroutines)))
        if with_goroutines or request.observed_frames:
            result.observations=attach_contexts(result.functions,gs,budget=decoder_session.graph_budget)
            ok=(gs.discovery_complete and gs.enumeration_complete and not runtime.stops
                and 'observations_limit' not in decoder_session.graph_budget.stops
                and all(o.status in ('matched','decoded_not_entry_reached','not_selected') for o in result.observations))
            result.completion['observations']='complete' if ok else 'partial'
    result.usage=dict(runtime=runtime.summary(),scope=budget.summary(),graph=decoder_session.graph_budget.summary(),
        code=dict(read_bytes=decoder_session.code_budget.read_bytes,instructions=decoder_session.code_budget.instructions,
                  limits=vars(decoder_session.code_budget.limits)))
    scope.usage=result.usage
    return result
