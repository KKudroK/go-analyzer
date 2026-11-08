from shared.runtime_state import RuntimeBudget,RuntimeLimits,BudgetExceeded,discovery_ranges
from runtime_recovery.session import check_target,get_modules
from shared.runtime_state.reader import BudgetMemory
from runtime_recovery.runtime_metadata import recover_types
from .models import HeapReport
from .discovery import find_allspans,validate_mheap
from .allocations import enumerate_slots
from .payloads import read_slot_payload
from .spans import validate_span_ownership

def recover_heap(memory,module_addresses=None,*,profile,allspans_address=None,mheap_address=None,preview_bytes=None,limits=None,budget=None,fallback=None,session=None):
    if session is not None:
        session.require_same_input(memory,profile)
        session.require_options(module_addresses=module_addresses,allspans_address=allspans_address,mheap_address=mheap_address,runtime_limits=limits,fallback=fallback)
        if budget is not None and budget is not session.runtime_budget:raise ValueError('session budget mismatch')
        if preview_bytes not in (None,0):raise ValueError('session heap cache uses separate typed views for payloads')
        settings=session.settings
        return session.memo('heap',lambda:_recover_heap(memory,settings.module_addresses,profile=profile,
            allspans_address=settings.allspans_address,mheap_address=settings.mheap_address,preview_bytes=0,
            budget=session.runtime_budget,fallback=settings.fallback,session=session))
    return _recover_heap(memory,module_addresses,profile=profile,allspans_address=allspans_address,mheap_address=mheap_address,
                         preview_bytes=preview_bytes,limits=limits,budget=budget,fallback=fallback)

def _recover_heap(memory,module_addresses=None,*,profile,allspans_address=None,mheap_address=None,preview_bytes=None,limits=None,budget=None,fallback=None,session=None):
    check_target(memory,profile)
    preview_bytes=64 if preview_bytes is None else preview_bytes;fallback=bool(fallback)
    if type(preview_bytes) is not int or not 0<=preview_bytes<=4096:raise ValueError('preview_bytes must be 0..4096')
    budget=budget or RuntimeBudget(limits or RuntimeLimits(preview_bytes=preview_bytes))
    result=HeapReport(profile.id,dict(pid=memory.pid,starttime=memory.starttime,capture_complete=memory.capture_complete))
    result.payload_complete=False if preview_bytes else None
    try:
        modules,mod_complete=session.get_modules() if session else get_modules(memory,module_addresses,budget=budget)
        result.scope=dict(module_addresses=[m.address for m in modules],ranges=discovery_ranges(memory,modules,fallback=fallback),
                          mode='explicit_allspans' if allspans_address is not None or mheap_address is not None else 'captured_writable_fallback' if fallback else 'module_globals',
                          object_scope='allocation_slots; no_GC_liveness_or_recursive_values')
        result.candidates=find_allspans(memory,modules,profile=profile,budget=budget,
            allspans_address=allspans_address,mheap_address=mheap_address,fallback=fallback)
        result.discovery_complete=not budget.stops and (mod_complete or allspans_address is not None or mheap_address is not None)
        supported=[c for c in result.candidates if c.status in ('valid','partial')]
        if len(supported)!=1:result.issues.append('ambiguous_allspans' if len(supported)>1 else 'allspans_not_recovered')
        else:
            candidate=supported[0];result.spans=candidate.records;result.enumeration_complete=candidate.enumeration_complete
            if validate_span_ownership(result.spans):
                candidate.status='invalid';candidate.enumeration_complete=False;result.enumeration_complete=False
                result.issues.append('overlapping_live_span_ownership')
            result.mheap=validate_mheap(memory,candidate,profile=profile,budget=budget,address=mheap_address)
            types={}
            type_reports=session.get_types() if session else [recover_types(BudgetMemory(memory,budget),m.address) for m in modules if m.status!='invalid']
            for report in type_reports:
                for t in report.records:
                    if t.get('status')=='valid':types[t['address']]=t
            for span in result.spans:
                for slot in enumerate_slots(memory,span,profile=profile,budget=budget,sweep_context=result.mheap):
                    result.slots.append(slot)
                    try:
                        read_slot_payload(memory,slot,span,types,profile=profile,budget=budget,preview_bytes=preview_bytes)
                    except BudgetExceeded as exc:
                        slot.payload_status='partial';slot.issues.append(str(exc))
                        if exc.kind!='preview_bytes':raise
            result.allocation_complete=all(s.allocation_status in ('valid','not_applicable') for s in result.spans)
            if preview_bytes:result.payload_complete=all(s.payload_status in ('valid','not_applicable') for s in result.slots)
    except BudgetExceeded as exc:result.issues.append(str(exc))
    result.usage=budget.summary()
    return result
