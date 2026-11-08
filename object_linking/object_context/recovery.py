"""One input session supplies all state; saved reports are not cross-joined."""
from shared.runtime_state import RuntimeBudget, RuntimeLimits, BudgetExceeded
from runtime_recovery.session import check_target, get_modules
from shared.runtime_state.reader import BudgetMemory
from runtime_recovery.runtime_metadata import recover_types
from runtime_recovery.heap_recovery import recover_heap
from runtime_recovery.heap_recovery.references import match_stack_references
from runtime_recovery.goroutine_recovery import recover_goroutines
from .models import ObjectContextReport, ObjectWork, ObjectLimits
from .index import AllocationIndex, TypeIndex, seed_views
from .graph import build_graph
from .context import link_contexts


def _recover_object_context(memory, module_addresses=None, *, profile, limits=None,
                           object_limits=None, allgs_address=None, allspans_address=None,
                           mheap_address=None, fallback=False, session=None):
    check_target(memory, profile)
    budget = session.runtime_budget if session else RuntimeBudget(limits or RuntimeLimits())
    work = session.object_work if session else ObjectWork(object_limits or ObjectLimits())
    result = ObjectContextReport(profile.id, dict(pid=memory.pid, starttime=memory.starttime,
                                                 capture_complete=memory.capture_complete))
    result.completion = dict(modules=False, heap=False, types=False, goroutines=False,
                             values=False, graph=False, contexts=False)
    resource_usage=None
    result.scope = dict(roots='direct_allocation_types_and_stack_address_candidates',
                        pointer_maps='not_decoded', variable_roles='unknown',
                        registers='not_used_as_roots', unknown_type_slots=0,
                        original_elf_required=False, whole_process_object_census=False)
    try:
        modules, complete = session.get_modules() if session else get_modules(memory, module_addresses, budget=budget)
        addresses = [m.address for m in modules if m.status != 'invalid']
        result.scope['module_addresses'] = addresses
        result.completion['modules'] = bool(addresses) and complete and all(m.status == 'valid' for m in modules)
        hp = session.get_heap() if session else recover_heap(memory, addresses, profile=profile, allspans_address=allspans_address,
                          mheap_address=mheap_address, preview_bytes=0, budget=budget, fallback=fallback)
        result.upstream['heap'] = hp.to_dict()
        result.completion['heap'] = hp.complete
        result.allocations = [s.to_dict() for s in hp.slots if s.occupancy == 'occupied']
        result.scope['unknown_type_slots'] = sum(s.type_address is None for s in hp.slots if s.occupancy == 'occupied')
        gs = session.get_goroutines() if session else recover_goroutines(memory, addresses, profile=profile, allgs_address=allgs_address,
                                unwind=True, budget=budget, fallback=fallback)
        result.upstream['goroutines'] = gs.to_dict()
        result.completion['goroutines'] = gs.complete
        types = []
        type_reports = []
        recovered = session.get_types() if session else [recover_types(BudgetMemory(memory,budget),a) for a in addresses]
        for tr in recovered:
            address=tr.module_address
            types.extend(tr.records)
            type_reports.append(dict(module_address=address, complete=tr.complete, issues=tr.issues,
                                     partial_records=sum(t['status'] != 'valid' for t in tr.records)))
        result.upstream['types'] = type_reports
        result.completion['types'] = bool(type_reports) and all(t['complete'] for t in type_reports)
        type_index, allocations = TypeIndex(types), AllocationIndex(hp)
        seeds = seed_views(hp, type_index)
        result.scope['typed_seeds'] = [v.key for v in seeds]
        result.views, result.edges = build_graph(memory, seeds, types=type_index,
            allocations=allocations, profile=profile, budget=budget, work=work)
        if session and session.settings.reserve_resource_objects:
            from object_linking.resource_references.recovery import recover_resource_graph
            result.views,result.edges,resource_usage=recover_resource_graph(memory,result.views,result.edges,
                seeds=seeds,types=type_index,allocations=allocations,profile=profile,budget=budget)
            result.scope['resource_objects']=resource_usage
        candidates = match_stack_references(memory, gs, hp, profile=profile, budget=budget)
        result.scope['stack_address_candidates'] = len(candidates)
        result.context_links = link_contexts(gs, hp, candidates, (result.views, result.edges),
                                            allocations=allocations, work=work)
        values_available = bool(seeds) or (hp.complete and result.completion['types'])
        result.completion['values'] = bool(values_available and all(v.status == 'valid' for v in result.views)
                                           and not work.stops and not budget.stops)
        result.completion['graph'] = result.completion['values'] and all(e.status == 'resolved' for e in result.edges)
        result.completion['contexts'] = bool(gs.complete and hp.complete and hp.references_complete and not work.stops and not budget.stops)
        result.upstream['stack_references'] = dict(complete=hp.references_complete, issues=hp.issues)
    except BudgetExceeded as exc:
        result.issues.append(str(exc))
    result.usage = dict(runtime=budget.summary(), objects=work.summary())
    if resource_usage is not None:result.usage['resource_objects']=resource_usage['usage']
    return result


def recover_object_context(memory,module_addresses=None,*,profile,limits=None,object_limits=None,
                           allgs_address=None,allspans_address=None,mheap_address=None,fallback=None,session=None):
    if session:
        session.require_same_input(memory,profile)
        session.require_options(module_addresses=module_addresses,runtime_limits=limits,object_limits=object_limits,
            allgs_address=allgs_address,allspans_address=allspans_address,mheap_address=mheap_address,fallback=fallback)
        st=session.settings
        return session.memo('object_context',lambda:_recover_object_context(memory,st.module_addresses,profile=profile,
            session=session,allgs_address=st.allgs_address,allspans_address=st.allspans_address,mheap_address=st.mheap_address,
            fallback=st.fallback))
    return _recover_object_context(memory,module_addresses,profile=profile,limits=limits,object_limits=object_limits,
        allgs_address=allgs_address,allspans_address=allspans_address,mheap_address=mheap_address,fallback=bool(fallback))
