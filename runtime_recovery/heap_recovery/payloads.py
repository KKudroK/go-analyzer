from shared.runtime_state.reader import read_evidence,integer

def read_slot_payload(memory,slot,span,type_report,*,profile,budget,preview_bytes=64):
    if slot.occupancy!='occupied':slot.payload_status='not_applicable';return slot
    f=span.fields;size=slot.allocation_size;cls=f['spanclass']>>1;noscan=bool(f['spanclass']&1)
    c=profile.constants;slot.payload_base=slot.allocation_base;slot.payload_size=size
    if cls==0:slot.payload_size=f['limit']-slot.allocation_base
    pointer=None;basis=None
    if noscan and size==c['tiny_size']:slot.object_kind='tiny_block'
    elif not noscan and size>c['min_size_for_malloc_header']:
        if cls:
            slot.payload_base+=c['malloc_header_size'];slot.payload_size-=c['malloc_header_size']
            read=read_evidence(memory,slot.allocation_base,8,budget=budget)
            pointer=integer(read,slot.allocation_base,8);slot.type_evidence=read.to_dict();basis='malloc_header'
        else:pointer=f['largeType'];basis='largeType';slot.type_evidence=dict(span_address=span.address,field='largeType',value=pointer)
    records=type_report.records if hasattr(type_report,'records') else type_report
    records=([records[pointer]] if pointer in records else []) if isinstance(records,dict) else records
    matches=[t for t in records if t.get('address')==pointer and t.get('status')=='valid'] if pointer else []
    if len(matches)==1 and slot.initialization in ('scan_frontier','bitmap'):
        t=matches[0];type_size=t.get('size',0)
        if 0<type_size<=slot.payload_size:
            slot.type_address=pointer;slot.type_name=t.get('name');slot.type_basis=basis
    if preview_bytes==0:slot.payload_status='not_requested';return slot
    size=min(preview_bytes,slot.payload_size)
    budget.take('preview_bytes',size)
    r=read_evidence(memory,slot.payload_base,size,budget=budget)
    slot.preview=r.to_dict();slot.payload_status='valid' if r.complete else 'partial'
    return slot
