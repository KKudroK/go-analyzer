"""One core session, shared read budgets, independently useful graph evidence."""
from runtime_discovery.moduledata import parse_moduledata, scan_moduledata
from runtime_recovery.runtime_metadata import Limits, recover_functions, recover_pc_metadata
from runtime_recovery.runtime_metadata.functions import function_candidate_usable
from shared.runtime_state import RuntimeBudget, RuntimeLimits, BudgetExceeded
from runtime_recovery.session import check_target
from shared.runtime_state.reader import BudgetMemory
from reconstruction.code_recovery import CodeLimits, CodeBudget, CapstoneDecoder, extract_function_bytes, decode_function_bytes
from reconstruction.code_recovery.models import FunctionCode
from runtime_recovery.runtime_metadata.ranges import ambiguous_function_ranges
from reconstruction.code_recovery.recovery import _annotate
from reconstruction.control_flow.models import ControlFlowReport, GraphBudget, GraphLimits
from reconstruction.control_flow.instructions import DetailDecoder, structure_instructions
from reconstruction.control_flow.cfg import build_cfg
from reconstruction.control_flow.calls import FunctionIndex, resolve_calls
from reconstruction.control_flow.observations import attach_contexts


class ScanMemory(BudgetMemory):
    def read_partial(self, address, size):
        self.budget.take('scan_bytes', size)
        return super().read_partial(address, size)


def recover_control_flow(memory, module_addresses=None, *, profile, function_names=None,
                         function_addresses=None, with_goroutines=None, code_limits=None,
                         metadata_limits=None, runtime_limits=None, graph_limits=None,
                         allgs_address=None, scope_request=None, scope_limits=None, session=None):
    if session is not None:
        from dataclasses import replace
        from application.control_flow_scoped import recover_scoped
        session.require_same_input(memory,profile)
        req=scope_request or session.settings.scope_request
        req=replace(req,function_names=req.function_names+tuple(function_names or ()),
                    function_addresses=req.function_addresses+tuple(function_addresses or ()))
        session.require_options(module_addresses=module_addresses,scope_request=req,scope_limits=scope_limits,
            with_goroutines=with_goroutines,allgs_address=allgs_address,code_limits=code_limits,
            graph_limits=graph_limits,runtime_limits=runtime_limits,metadata_limits=metadata_limits)
        st=session.settings
        return session.memo('control_flow',lambda:recover_scoped(memory,st.module_addresses,profile=profile,
            scope_request=st.scope_request,scope_limits=st.scope_limits,with_goroutines=st.with_goroutines,
            allgs_address=st.allgs_address,code_limits=st.code_limits,metadata_limits=st.metadata_limits,
            runtime_limits=st.runtime_limits,graph_limits=st.graph_limits,session=session))
    with_goroutines=bool(with_goroutines)
    if scope_request is not None:
        from application.control_flow_scoped import recover_scoped
        return recover_scoped(memory,module_addresses,profile=profile,scope_request=scope_request,
            scope_limits=scope_limits,function_names=function_names,function_addresses=function_addresses,
            with_goroutines=with_goroutines,code_limits=code_limits,metadata_limits=metadata_limits,
            runtime_limits=runtime_limits,graph_limits=graph_limits,allgs_address=allgs_address)
    check_target(memory, profile)
    if profile.id != 'go1.26.0-linux-amd64':
        raise ValueError('unsupported control flow profile')
    names, addresses = set(function_names or []), set(function_addresses or [])
    if any(not isinstance(n,str) or not n for n in names):
        raise ValueError('function names must be nonempty strings')
    requested_modules = list(dict.fromkeys(module_addresses)) if module_addresses is not None else None
    for address in list(addresses) + (requested_modules or []) + ([] if allgs_address is None else [allgs_address]):
        if type(address) is not int or not 0 <= address < 1 << 64:
            raise ValueError('addresses must be inside the 64-bit address space')
    if allgs_address is not None and not with_goroutines:
        raise ValueError('--allgs-address requires --with-goroutines')
    runtime = RuntimeBudget(runtime_limits or RuntimeLimits())
    graph = GraphBudget(graph_limits or GraphLimits())
    code_budget = CodeBudget(code_limits or CodeLimits())
    metadata_limits = metadata_limits or Limits()
    linear, detail = CapstoneDecoder(), DetailDecoder()
    wrapped = BudgetMemory(memory, runtime)
    result = ControlFlowReport(profile.id, dict(pid=memory.pid,starttime=memory.starttime,
        capture_complete=memory.capture_complete), detail.version,
        dict(names=sorted(names),addresses=sorted(addresses)))
    result.completion = dict(source=False, processing=False, cfg_closed=False, call_targets=False,
                             observations='partial' if with_goroutines else 'not_requested')
    sources, modules, selected = [], [], []
    matched_names, matched_addresses = set(), set()
    discovery_complete = False
    try:
        if requested_modules is not None:
            limit = runtime.limits.max_candidates
            modules = [parse_moduledata(wrapped, a) for a in requested_modules[:limit]]
            discovery_complete = len(requested_modules) <= limit
            result.discovery = dict(mode='specified_moduledata',scan_complete=discovery_complete,
                                    candidates=[m.to_dict() for m in modules])
        else:
            scan = scan_moduledata(ScanMemory(memory,runtime),max_candidates=runtime.limits.max_candidates,
                                   max_pcheader_candidates=runtime.limits.max_candidates)
            modules = [m for m in scan.candidates if function_candidate_usable(m)]
            discovery_complete = scan.scan_complete
            result.discovery = scan.to_dict()
            result.discovery['mode'] = 'captured_module_scan'
        for module in modules:
            source = recover_functions(wrapped,module.address,limits=metadata_limits)
            sources.append(source)
            result.sources.append(dict(module_address=module.address,functions_complete=source.complete,
                pc_metadata_complete=False,issues=list(source.issues)))
        ambiguous = ambiguous_function_ranges(sources)
        for source in sources:
            for fn in source.records:
                if fn['name'] in names:
                    matched_names.add(fn['name'])
                if fn['entry_pc'] in addresses:
                    matched_addresses.add(fn['entry_pc'])
                if (names or addresses) and fn['name'] not in names and fn['entry_pc'] not in addresses:
                    continue
                if (source.module_address,fn['index']) in ambiguous:
                    fn = dict(fn,issues=fn['issues']+[dict(code='ambiguous_function_ranges',status='invalid')])
                selected.append((source.module_address,fn))
        by_module = {}
        for address,fn in selected:
            by_module.setdefault(address,[]).append(fn)
        for source,summary in zip(sources,result.sources):
            if source.module_address not in by_module:
                summary['pc_metadata_complete'] = True  # No selected instructions need annotations.
                continue
            pc = recover_pc_metadata(wrapped,source.module_address,limits=metadata_limits)
            summary['pc_metadata_complete'] = pc.complete
            summary['issues'].extend(pc.issues)
            pc_functions = {f['index']:f for f in pc.functions}
            for fn in by_module[source.module_address]:
                extracted = extract_function_bytes(wrapped,fn,budget=code_budget)
                decoded = decode_function_bytes(extracted,decoder=linear,budget=code_budget)
                item = FunctionCode(extracted,decoded)
                _annotate(item,pc,pc_functions.get(fn['index']))
                instructions = structure_instructions(item,decoder=detail,budget=graph)
                flow = build_cfg(item,instructions,budget=graph)
                flow.module_address = source.module_address
                result.functions.append(flow)
    except BudgetExceeded as exc:
        result.issues.append(str(exc))
    done = {f.key for f in result.functions}
    result.unprocessed_functions = [dict(module_address=a,index=fn['index'],entry_pc=fn['entry_pc'],name=fn['name'])
                                    for a,fn in selected if (a,fn['index']) not in done]
    result.unmatched_selectors = ([dict(kind='name',value=n) for n in sorted(names-matched_names)]
                                 + [dict(kind='address',value=a) for a in sorted(addresses-matched_addresses)])
    # Calls and graph evidence remain usable even if later optional G reads stop.
    result.calls = resolve_calls(result.functions,FunctionIndex(sources),budget=graph)
    result.completion['source'] = (bool(sources) and discovery_complete and len(sources) == len(modules)
        and all(s['functions_complete'] and s['pc_metadata_complete'] for s in result.sources))
    result.completion['processing'] = (bool(result.functions) and not result.unprocessed_functions
        and not runtime.stops and not graph.stops and all(f.processing_complete for f in result.functions))
    result.completion['cfg_closed'] = bool(result.functions) and all(f.cfg_closed for f in result.functions)
    result.completion['call_targets'] = ('calls_limit' not in graph.stops
        and all(c.status == 'resolved' for c in result.calls) and result.completion['processing'])
    if with_goroutines:
        from runtime_recovery.goroutine_recovery import recover_goroutines
        gs = recover_goroutines(memory,[m.address for m in modules if m.status != 'invalid'],
            profile=profile,allgs_address=allgs_address,unwind=True,budget=runtime)
        result.goroutines = dict(complete=gs.complete,discovery_complete=gs.discovery_complete,
            enumeration_complete=gs.enumeration_complete,context_complete=gs.context_complete,
            unwind_complete=gs.unwind_complete,issues=gs.issues,scope=gs.scope,
            counts=dict(goroutines=len(gs.goroutines),frames=sum(len(g.frames) for g in gs.goroutines)))
        result.observations = attach_contexts(result.functions,gs,budget=graph)
        # Scope is available recovered frames, not proof that every stack unwound.
        # Unselected frames do not make selected overlays incomplete.
        ok = (gs.discovery_complete and gs.enumeration_complete and not runtime.stops
              and 'observations_limit' not in graph.stops
              and all(o.status in ('matched','decoded_not_entry_reached','not_selected') for o in result.observations))
        result.completion['observations'] = 'complete' if ok else 'partial'
    result.usage = dict(runtime=runtime.summary(),graph=graph.summary(),
                        code=dict(read_bytes=code_budget.read_bytes,instructions=code_budget.instructions,
                                  limits=vars(code_budget.limits)))
    return result
