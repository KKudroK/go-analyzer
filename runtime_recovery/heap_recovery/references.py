from bisect import bisect_right
from shared.runtime_state import BudgetExceeded
from shared.runtime_state.reader import read_evidence
from .models import ReferenceCandidate

def match_stack_references(memory,goroutine_report,heap_report,*,profile,budget):
    try:
        return _match_stack_references(memory,goroutine_report,heap_report,profile=profile,budget=budget)
    except BudgetExceeded as exc:
        heap_report.references_complete=False
        heap_report.issues.append(str(exc))
        return heap_report.pointer_candidates

def _match_stack_references(memory,goroutine_report,heap_report,*,profile,budget):
    # Any overlapping allocation ownership rejects both intervals, not just the second.
    slots=sorted((s for s in heap_report.slots if s.occupancy=='occupied'),key=lambda s:s.allocation_base)
    ambiguous=set();largest_end=-1;owner=None
    for i,s in enumerate(slots):
        if s.allocation_base<largest_end:ambiguous.add(i);ambiguous.add(owner)
        if s.allocation_base+s.allocation_size>largest_end:largest_end=s.allocation_base+s.allocation_size;owner=i
    slots=[s for i,s in enumerate(slots) if i not in ambiguous];starts=[s.allocation_base for s in slots]
    out=[];seen=set();heap_report.pointer_candidates=out;heap_report.references_complete=True
    for g in goroutine_report.goroutines:
        for frame in g.frames:
            if frame.status!='valid' or frame.frame_end is None:continue
            tail=b'';tail_end=None
            for a in range(frame.sp,frame.frame_end,min(memory.max_read_size,65536)):
                r=read_evidence(memory,a,min(memory.max_read_size,65536,frame.frame_end-a),budget=budget)
                if r.gaps:
                    heap_report.references_complete=False
                    heap_report.issues.append(dict(code='stack_reference_read_gap',goroutine_address=g.address,frame_index=frame.index,read=r.to_dict()))
                # Join only adjacent fragments, never gaps, then examine complete aligned words.
                pieces=[]
                for f in r.fragments:
                    previous=tail if tail_end==f.address else b''
                    pieces.append((f.address-len(previous),previous+f.data))
                    tail=(previous+f.data)[-7:];tail_end=f.address+len(f.data)
                for base,data in pieces:
                    for va in range((base+7)//8*8,base+len(data)-7,8):
                        target=int.from_bytes(data[va-base:va-base+8],'little');i=bisect_right(starts,target)-1
                        if i<0:continue
                        s=slots[i]
                        if target>=s.allocation_base+s.allocation_size or (g.address,va) in seen:continue
                        seen.add((g.address,va));budget.take('slots')
                        out.append(ReferenceCandidate(g.address,g.goid,frame.index,va,target,s.span_address,s.allocation_base,target-s.allocation_base))
    return out
