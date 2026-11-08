from shared.runtime_state import RuntimeBudget,RuntimeLimits,BudgetExceeded,discovery_ranges
from runtime_recovery.session import check_target,get_modules,PCIndex
from .models import GoroutineReport
from .discovery import find_allgs
from .context import resolve_context
from .unwind import unwind_goroutine

def recover_goroutines(memory,module_addresses=None,*,profile,allgs_address=None,unwind=None,limits=None,budget=None,fallback=None,session=None):
    if session is not None:
        session.require_same_input(memory,profile)
        session.require_options(module_addresses=module_addresses,allgs_address=allgs_address,runtime_limits=limits,fallback=fallback)
        if budget is not None and budget is not session.runtime_budget:raise ValueError('session budget mismatch')
        if unwind is False:raise ValueError('session Goroutine cache always includes unwinding')
        settings=session.settings
        return session.memo('goroutines',lambda:_recover_goroutines(memory,settings.module_addresses,profile=profile,
            allgs_address=settings.allgs_address,unwind=True,budget=session.runtime_budget,fallback=settings.fallback,session=session))
    return _recover_goroutines(memory,module_addresses,profile=profile,allgs_address=allgs_address,unwind=unwind,
                               limits=limits,budget=budget,fallback=fallback)

def _recover_goroutines(memory,module_addresses=None,*,profile,allgs_address=None,unwind=None,limits=None,budget=None,fallback=None,session=None):
    check_target(memory,profile)
    budget=budget or RuntimeBudget(limits or RuntimeLimits());unwind=bool(unwind);fallback=bool(fallback)
    result=GoroutineReport(profile.id,dict(pid=memory.pid,starttime=memory.starttime,capture_complete=memory.capture_complete))
    result.unwind_complete=False if unwind else None
    try:
        modules,mod_complete=session.get_modules() if session else get_modules(memory,module_addresses,budget=budget)
        result.scope=dict(module_addresses=[m.address for m in modules],ranges=discovery_ranges(memory,modules,fallback=fallback),
                          mode='explicit_allgs' if allgs_address is not None else 'captured_writable_fallback' if fallback else 'module_globals',
                          identity_basis='structural_inference; active_runtime_membership_unproven')
        result.candidates=find_allgs(memory,modules,profile=profile,budget=budget,address=allgs_address,fallback=fallback)
        result.discovery_complete=not budget.stops and (mod_complete or allgs_address is not None)
        supported=[c for c in result.candidates if c.status in ('valid','partial')]
        if len(supported)!=1:
            result.issues.append('ambiguous_allgs' if len(supported)>1 else 'allgs_not_recovered')
        else:
            candidate=supported[0];result.goroutines=candidate.records
            result.enumeration_complete=candidate.enumeration_complete
            pc=(session.get_pc_index() if session else PCIndex(memory,modules,budget=budget)) if unwind else None
            for g in result.goroutines:
                g.context=resolve_context(memory,g,pc,profile=profile,budget=budget)
                if unwind:g.frames=unwind_goroutine(memory,g,g.context,pc,profile=profile,budget=budget)
            result.context_complete=all(g.context.status in ('valid','not_applicable') for g in result.goroutines)
            if unwind:result.unwind_complete=all(g.context.unwind_status in ('valid','not_applicable') for g in result.goroutines)
    except BudgetExceeded as exc:result.issues.append(str(exc))
    result.usage=budget.summary()
    return result
