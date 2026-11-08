from shared.runtime_state.reader import read_evidence,integer
from .models import AllocationSlot

def enumerate_slots(memory,span,*,profile,budget,sweep_context=None):
    if span.state!='inuse':span.allocation_status='not_applicable';return
    if span.status!='valid':span.allocation_status=span.status;return
    f=span.fields;n=f['nelems'];frontier=f['freeindex'];scan=f['freeIndexForScan']
    gen=(sweep_context or {}).get('sweepgen')
    delta=None if gen is None else (f['sweepgen']-gen)&0xffffffff
    sweep={0:'swept',1:'cached_unswept',3:'cached_swept',0xfffffffe:'unswept',0xffffffff:'sweeping'}.get(delta,'unknown')
    bitmap_size=(n+7)//8
    bitmap_overflow=f['allocBits']+bitmap_size>1<<64
    if bitmap_overflow:span.issues.append('alloc_bits_range_overflow')
    bitmap=read_evidence(memory,f['allocBits'],bitmap_size,budget=budget) if f['allocBits'] and not bitmap_overflow else None
    span.allocation_evidence=dict(bitmap=bitmap.to_dict() if bitmap else None,freeindex=frontier,
        free_index_for_scan=scan,global_sweepgen=gen,span_sweepgen=f['sweepgen'],sweep_state=sweep,
        bitmap_address=f['allocBits'],bitmap_size=bitmap_size,bitmap_range_valid=not bitmap_overflow)
    # Bounded by the uint16 field; this is no unbounded allocation from a dump length.
    bits=[integer(bitmap,bitmap.address+i,1) if bitmap else None for i in range((n+7)//8)]
    occupied=[True if i<frontier else None if bits[i//8] is None else bool(bits[i//8]&(1<<(i%8))) for i in range(n)]
    conflict=(all(v is not None for v in occupied) and sum(occupied)!=f['allocCount'])
    if conflict:span.issues.append('allocation_counter_conflict')
    unstable=conflict or sweep=='sweeping' or (gen is not None and sweep=='unknown')
    span.allocation_status='partial' if bitmap_overflow or unstable or any(v is None for v in occupied) else 'valid'
    for i,value in enumerate(occupied):
        budget.take('slots')
        raw_basis='freeindex' if i<frontier else 'allocBits' if value is not None else 'bitmap_unavailable'
        occupancy='unknown' if unstable or value is None else 'occupied' if value else 'free'
        initialized=('scan_frontier' if i<scan else 'bitmap' if bits[i//8] is not None and bits[i//8]&(1<<(i%8)) else 'pending_or_unproven')
        if occupancy!='occupied' or sweep in ('sweeping','unswept','cached_unswept'):initialized='unknown'
        slot=AllocationSlot(span.address,i,span.start+i*f['elemsize'],f['elemsize'],occupancy,
            raw_basis if not unstable else 'conflicting_allocator_snapshot',initialized,sweep)
        slot.captured=memory.is_captured(slot.allocation_base,slot.allocation_size)
        yield slot
