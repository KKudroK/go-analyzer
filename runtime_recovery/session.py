"""Adapters to existing metadata with one shared command work budget."""
from runtime_discovery.moduledata import parse_moduledata,scan_moduledata
from runtime_recovery.runtime_metadata import recover_functions,recover_pc_metadata,lookup_pcs
from shared.runtime_state.reader import BudgetMemory

def check_target(memory,profile):
    if memory.architecture!=profile.architecture:raise ValueError('memory architecture differs from runtime profile')

def get_modules(memory,addresses,*,budget):
    wrapped=BudgetMemory(memory,budget)
    if addresses is not None:
        return [parse_moduledata(wrapped,a) for a in dict.fromkeys(addresses)],True
    # Legacy scanner has its own bounded chunks; every read also consumes the shared scan budget.
    class ScanMemory(BudgetMemory):
        def read_partial(self,address,size):
            self.budget.take('scan_bytes',size)
            return super().read_partial(address,size)
    result=scan_moduledata(ScanMemory(memory,budget),max_candidates=budget.limits.max_candidates,
                          max_pcheader_candidates=budget.limits.max_candidates)
    return [c for c in result.candidates if c.status!='invalid'],result.scan_complete

class PCIndex:
    def __init__(self,memory,modules,*,budget):
        wrapped=BudgetMemory(memory,budget);self.reports=[];self.metadata={}
        for module in modules:
            if module.status=='invalid':continue
            functions=recover_functions(wrapped,module.address)
            for fn in functions.records:
                meta=fn.get('metadata')
                if meta and meta['entry_offset']==fn.get('entry_offset'):
                    self.metadata[module.address,fn['index']]=meta
            self.reports.append(recover_pc_metadata(wrapped,module.address))
        self.cache={}

    @classmethod
    def from_catalog(cls,catalog):
        obj=cls.__new__(cls);obj.reports=list(catalog.pc_reports.values());obj.metadata={};obj.cache={}
        for key,entry in catalog.entries.items():
            meta=entry.function.get('metadata')
            if meta and meta.get('entry_offset')==entry.function.get('entry_offset'):obj.metadata[key]=meta
        return obj

    def lookup(self,pc):
        if pc in self.cache:return self.cache[pc]
        matches=[]
        for report in self.reports:
            query=next(lookup_pcs(report,[pc]))
            if query.function:
                matches.append(dict(function=query.function,fields=query.fields,inline=query.inline,
                    metadata=self.metadata.get((report.module_address,query.function['index']))))
        value=matches[0] if len(matches)==1 else None
        self.cache[pc]=value
        return value
