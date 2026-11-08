"""Every byte read is charged, and every absent byte remains absent."""
from memory_input import ReadResult, MemoryReadError

EvidenceRead = ReadResult

def read_evidence(memory,address,size,*,budget):
    memory._check_range(address,size)
    budget.take('read_bytes',size)
    fragments=[];gaps=[]
    for start in range(address,address+size,memory.max_read_size):
        r=memory.read_partial(start,min(memory.max_read_size,address+size-start))
        fragments.extend(r.fragments);gaps.extend(r.gaps)
    return ReadResult(address,size,tuple(fragments),tuple(gaps))

def bytes_at(evidence,address,size):
    cursor=address;end=address+size;parts=[]
    for f in evidence.fragments:
        if f.address<=cursor<f.address+len(f.data):
            stop=min(end,f.address+len(f.data));parts.append(f.data[cursor-f.address:stop-f.address]);cursor=stop
        if cursor==end:return b''.join(parts)
    return None

def integer(evidence,address,size):
    data=bytes_at(evidence,address,size)
    return None if data is None else int.from_bytes(data,'little')

def read_struct(memory,address,name,*,profile,budget):
    layout=profile.structs[name]
    # Required prefix only; unused trailing fields need not be captured.
    size=max(f['offset']+f['size'] for f in layout['fields'].values())
    evidence=read_evidence(memory,address,size,budget=budget)
    values={n:integer(evidence,address+f['offset'],f['size']) for n,f in layout['fields'].items()}
    return values,evidence

class BudgetMemory:
    """Charge existing metadata parsers to the same command budget."""
    def __init__(self,memory,budget):self.memory,self.budget=memory,budget
    def __getattr__(self,name):return getattr(self.memory,name)
    def read_partial(self,address,size):return read_evidence(self.memory,address,size,budget=self.budget)
    def read(self,address,size):
        r=self.read_partial(address,size)
        if not r.complete:raise MemoryReadError(r)
        return b''.join(f.data for f in r.fragments)


class ScanMemory(BudgetMemory):
    def read_partial(self, address, size):
        self.budget.take('scan_bytes', size)
        return super().read_partial(address, size)
