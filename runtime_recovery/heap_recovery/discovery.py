from shared.runtime_state.census import find_slices
from shared.runtime_state.reader import read_evidence,integer
from .spans import parse_span

def find_allspans(memory,modules,*,profile,budget,allspans_address=None,mheap_address=None,fallback=False):
    if mheap_address is not None:
        derived=mheap_address+profile.structs['mheap']['fields']['allspans']['offset']
        if allspans_address is not None and derived!=allspans_address:raise ValueError('mheap and allspans addresses conflict')
        allspans_address=derived
    return find_slices(memory,modules,profile=profile,budget=budget,address=allspans_address,
                       parse_record=parse_span,kind='spans',fallback=fallback)

def validate_mheap(memory,candidate,*,profile,budget,address=None):
    layout=profile.structs['mheap'];off=layout['fields']['allspans']['offset']
    base=candidate.address-off
    result=dict(address=base if base>=0 else None,status='unavailable',identity_basis='containing_layout_candidate',sweepgen=None)
    if address is not None and address!=base:result['status']='invalid';return result
    if base<0 or base%8 or not memory.is_mapped(base,layout['size']):return result
    read=read_evidence(memory,base,off+24,budget=budget);result['evidence']=read.to_dict()
    if not read.complete:return result
    gen=integer(read,base+layout['fields']['sweepgen']['offset'],4)
    if gen%2:result['status']='partial';result['reason']='odd_global_sweepgen';return result
    active=[s for s in candidate.records if s.status=='valid' and s.state=='inuse']
    compatible=sum(((s.fields['sweepgen']-gen)&0xffffffff) in (0,1,3,0xfffffffe,0xffffffff) for s in active)
    if len(active)<2 or compatible!=len(active):result['status']='partial';result['reason']='insufficient_or_conflicting_sweep_evidence';return result
    result.update(status='inferred',sweepgen=gen,identity_basis='mapped_captured_layout_and_span_generations',
                  consistency='unproven',compatible_spans=compatible)
    return result
