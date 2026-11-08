"""Bounded slice-header search over explicitly reported captured scopes."""
import struct
from .models import SliceCandidate
from .reader import read_evidence, integer

def merge_ranges(ranges):
    result=[]
    for a,b in sorted(ranges):
        if not 0<=a<b<=1<<64:continue
        if result and a<=result[-1][1]:result[-1]=(result[-1][0],max(b,result[-1][1]))
        else:result.append((a,b))
    return result

def discovery_ranges(memory,modules,*,fallback=False):
    scopes=[]
    if fallback:scopes=[(m.start,m.end) for m in memory.mappings if m.writable]
    else:
        for candidate in modules:
            if candidate.status=='invalid':continue
            for lo,hi in [('data','edata'),('noptrdata','enoptrdata'),('bss','ebss'),('noptrbss','enoptrbss')]:
                a,b=candidate.module.scalar(lo),candidate.module.scalar(hi)
                if a is not None and b is not None and a<b:scopes.append((a,b))
    return merge_ranges((max(a,m.start,c.start),min(b,m.end,c.end))
        for a,b in scopes for m in memory.mappings if m.writable
        for c in memory.captured_ranges if max(a,m.start,c.start)<min(b,m.end,c.end))

def valid_header(memory,data,length,capacity):
    return (data is not None and data>0 and data%8==0 and 0<length<=capacity
            and capacity<(1<<61) and data+capacity*8<=1<<64
            and memory.is_mapped(data,length*8))

def read_slice(memory,address,*,budget):
    r=read_evidence(memory,address,24,budget=budget)
    data,length,capacity=(integer(r,address+i,8) for i in (0,8,16))
    c=SliceCandidate(address,data,length,capacity,evidence=r.to_dict())
    if not r.complete:c.status='partial';c.issues.append('missing_slice_header')
    elif address%8 or not valid_header(memory,data,length,capacity):c.status='invalid';c.issues.append('invalid_slice_header')
    return c

def scan_slice_candidates(memory,ranges,*,profile,budget):
    for start,end in merge_ranges(ranges):
        cursor=start;tail=b'';tail_end=None
        while cursor<end:
            size=min(64*1024,memory.max_read_size,end-cursor)
            budget.take('scan_bytes',size)
            r=read_evidence(memory,cursor,size,budget=budget)
            for f in r.fragments:
                previous=tail if tail_end==f.address else b''
                data=previous+f.data;base=f.address-len(previous)
                for addr in range((base+7)//8*8,base+len(data)-23,8):
                    ptr,n,cap=struct.unpack_from('<3Q',data,addr-base)
                    if valid_header(memory,ptr,n,cap):
                        budget.take('candidates')
                        yield SliceCandidate(addr,ptr,n,cap,evidence=dict(header_address=addr,header_size=24,identity='structural_candidate'))
                tail=data[-23:];tail_end=f.address+len(f.data)
            if r.gaps:
                if 'scan_read_gap' not in budget.stops:budget.stops.append('scan_read_gap')
            cursor+=size
