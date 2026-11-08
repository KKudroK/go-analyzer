"""A successful sample never substitutes for a fully checked census."""
from .models import BudgetExceeded
from .discovery import read_slice, scan_slice_candidates, discovery_ranges
from .reader import read_evidence, integer

def find_slices(memory,modules,*,profile,budget,address,parse_record,kind,fallback=False):
    explicit=address is not None
    if explicit:
        budget.take('candidates');stream=iter([read_slice(memory,address,budget=budget)])
    else:stream=scan_slice_candidates(memory,discovery_ranges(memory,modules,fallback=fallback),profile=profile,budget=budget)
    results=[];cache={}
    try:
        for candidate in stream:
            if candidate.status!='candidate':
                if explicit:results.append(candidate)
                continue
            seen=set();ids=set();supported=0;failed=False
            try:
                # Stream pointer entries so missing tails do not erase the prefix.
                for i in range(candidate.length):
                    budget.take(kind)
                    r=read_evidence(memory,candidate.data+8*i,8,budget=budget)
                    ptr=integer(r,candidate.data+8*i,8)
                    if ptr is None:
                        candidate.issues.append(dict(code='missing_array_entry',index=i,read=r.to_dict()))
                        if not explicit and not supported and i>=7:break
                        continue
                    if ptr==0 or ptr%8 or not memory.is_mapped(ptr,1) or ptr in seen:
                        candidate.issues.append(dict(code='invalid_or_duplicate_record_pointer',index=i,pointer=ptr));failed=True
                        if not explicit and not supported:break
                        continue
                    seen.add(ptr)
                    if ptr not in cache:
                        cache[ptr]=parse_record(memory,ptr,profile=profile,budget=budget)
                    record=cache[ptr];candidate.records.append(record)
                    if record.status=='invalid':
                        failed=True
                        if not explicit and not supported:break
                    elif record.status in ('valid','unsupported'):
                        # Zero-filled idle/dead structures alone cannot identify a runtime global.
                        if getattr(record,'active',False) or getattr(record,'state','') in ('inuse','manual'):
                            supported+=1
                    if getattr(record,'active',False) and getattr(record,'goid',None):
                        if record.goid in ids:failed=True;candidate.issues.append('duplicate_active_goid')
                        ids.add(record.goid)
                    if i>=7 and not explicit and not supported:break
                if not supported and not explicit:
                    if not failed and (candidate.issues or any(r.status in ('partial','unavailable') for r in candidate.records)):
                        candidate.status='unavailable';candidate.issues.append('identity_unresolved_without_readable_records');results.append(candidate)
                    continue
                candidate.status=('invalid' if failed else 'partial' if candidate.issues or any(r.status in ('partial','unavailable') for r in candidate.records) else 'valid')
                candidate.enumeration_complete=(candidate.status=='valid' and len(candidate.records)==candidate.length)
            except BudgetExceeded as exc:
                candidate.status='partial';candidate.issues.append(str(exc))
                if explicit or supported:results.append(candidate)
                break
            results.append(candidate)
    except BudgetExceeded:
        pass
    return results
