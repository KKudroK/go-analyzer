from shared.runtime_state.reader import read_struct
from .models import SpanRecord

def validate_span_ownership(spans):
    """A live interval cannot simultaneously belong to two mspan descriptors."""
    live=sorted((s for s in spans if s.state in ('inuse','manual') and s.status!='invalid'
                 and s.start is not None and s.end is not None),key=lambda s:(s.start,s.end,s.address))
    end=-1;owner=None;conflicts={}
    for span in live:
        if span.start<end:
            conflicts[span.address]=span;conflicts[owner.address]=owner
        if span.end>end:end=span.end;owner=span
    for span in conflicts.values():
        span.status='invalid';span.issues.append('overlapping_live_span')
    return bool(conflicts)

def parse_span(memory,address,*,profile,budget):
    size=profile.structs['mspan']['size']
    if not 0<=address<address+size<=1<<64:
        return SpanRecord(address,'invalid',{},dict(address=address,size=size,reason='address_overflow'),issues=['span_range_overflow'])
    f,r=read_struct(memory,address,'mspan',profile=profile,budget=budget)
    span=SpanRecord(address,'valid' if r.complete else 'partial',f,r.to_dict())
    state=f['state'];span.state=profile.constants['span_states'].get(str(state))
    if state is None:return span
    def invalid(reason):span.status='invalid';span.issues.append(reason)
    if span.state is None:invalid('invalid_span_state');return span
    if state==0:return span  # Dead descriptors can contain obsolete geometry.
    start,pages=f['startAddr'],f['npages'];span.start=start
    if start is None or pages is None:return span
    if not start or start%profile.page_size or not pages or start+pages*profile.page_size>1<<64:
        invalid('invalid_span_extent');return span
    span.end=start+pages*profile.page_size
    if not memory.is_mapped(start,span.end-start):invalid('unmapped_span_extent');return span
    span.captured=memory.is_captured(start,span.end-start)
    if state==2:return span
    if f['isUserArenaChunk']:
        span.status='unsupported';span.issues.append('user_arena');return span
    if not r.complete:return span
    n,size=f['nelems'],f['elemsize'];cls=f['spanclass']>>1
    if not (n>0 and size>0 and n*size<=span.end-start and 0<=f['freeIndexForScan']<=f['freeindex']<=n and f['allocCount']<=n):
        invalid('invalid_slot_geometry');return span
    if not (start<f['limit']<=span.end and (cls==0 or f['limit']>=start+n*size)):
        invalid('invalid_span_limit')
    sizes=profile.constants['size_classes'];page_counts=profile.constants['size_class_pages']
    if cls>=len(sizes):invalid('invalid_size_class')
    elif cls and (sizes[cls]!=size or page_counts[cls]!=pages):invalid('size_class_geometry_mismatch')
    elif cls==0 and (n!=1 or size!=pages*profile.page_size):invalid('invalid_large_span')
    for name in ('allocBits','gcmarkBits'):
        if f[name] and f[name]%8:invalid('misaligned_'+name)
    return span
