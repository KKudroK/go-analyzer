"""One input session supplies all state; saved reports are not cross-joined."""
from runtime_state import RuntimeBudget, RuntimeLimits, BudgetExceeded
from runtime_state.session import check_target, get_modules
from runtime_state.reader import BudgetMemory
from runtime_metadata import recover_types
from heap_recovery import recover_heap
from heap_recovery.references import match_stack_references
from goroutine_recovery import recover_goroutines
from .models import ObjectContextReport, ObjectWork, ObjectLimits
from .index import AllocationIndex, TypeIndex, seed_views
from .graph import build_graph
from .context import link_contexts


def recover_object_context(memory, module_addresses=None, *, profile, limits=None,
                           object_limits=None, allgs_address=None, allspans_address=None,
                           mheap_address=None, fallback=False):
    check_target(memory, profile)
    budget = RuntimeBudget(limits or RuntimeLimits())
    work = ObjectWork(object_limits or ObjectLimits())
    result = ObjectContextReport(profile.id, dict(pid=memory.pid, starttime=memory.starttime,
                                                 capture_complete=memory.capture_complete))
    result.completion = dict(modules=False, heap=False, types=False, goroutines=False,
                             values=False, graph=False, contexts=False)
    result.scope = dict(roots='direct_allocation_types_and_stack_address_candidates',
                        pointer_maps='not_decoded', variable_roles='unknown',
                        registers='not_used_as_roots', unknown_type_slots=0,
                        original_elf_required=False, whole_process_object_census=False)
    try:
        modules, complete = get_modules(memory, module_addresses, budget=budget)
        addresses = [m.address for m in modules if m.status != 'invalid']
        result.scope['module_addresses'] = addresses
        result.completion['modules'] = bool(addresses) and complete and all(m.status == 'valid' for m in modules)
        hp = recover_heap(memory, addresses, profile=profile, allspans_address=allspans_address,
                          mheap_address=mheap_address, preview_bytes=0, budget=budget, fallback=fallback)
        result.upstream['heap'] = hp.to_dict()
        result.completion['heap'] = hp.complete
        result.allocations = [s.to_dict() for s in hp.slots if s.occupancy == 'occupied']
        result.scope['unknown_type_slots'] = sum(s.type_address is None for s in hp.slots if s.occupancy == 'occupied')
        gs = recover_goroutines(memory, addresses, profile=profile, allgs_address=allgs_address,
                                unwind=True, budget=budget, fallback=fallback)
        result.upstream['goroutines'] = gs.to_dict()
        result.completion['goroutines'] = gs.complete
        types = []
        type_reports = []
        for address in addresses:
            tr = recover_types(BudgetMemory(memory, budget), address)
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
    return result
