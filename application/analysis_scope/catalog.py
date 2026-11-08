"""Recover a lightweight all-function catalog before choosing code bodies."""
from runtime_discovery.moduledata import parse_moduledata, scan_moduledata
from runtime_recovery.runtime_metadata import Limits, recover_functions, recover_pc_metadata
from runtime_recovery.runtime_metadata.functions import function_candidate_usable
from shared.runtime_state import BudgetExceeded
from shared.runtime_state.reader import BudgetMemory
from runtime_recovery.session import check_target
from runtime_recovery.runtime_metadata.ranges import ambiguous_function_ranges
from .models import CatalogEntry, FunctionCatalog


class ScanMemory(BudgetMemory):
    def read_partial(self,address,size):
        self.budget.take('scan_bytes',size)
        return super().read_partial(address,size)


def recover_catalog(memory,module_addresses=None,*,profile,runtime_budget,metadata_limits=None):
    check_target(memory,profile)
    limits=metadata_limits or Limits()
    result=FunctionCatalog(dict(pid=memory.pid,starttime=memory.starttime,capture_complete=memory.capture_complete))
    wrapped=BudgetMemory(memory,runtime_budget)
    try:
        if module_addresses is None:
            scan=scan_moduledata(ScanMemory(memory,runtime_budget),max_candidates=runtime_budget.limits.max_candidates,
                                 max_pcheader_candidates=runtime_budget.limits.max_candidates)
            result.modules=[m for m in scan.candidates if function_candidate_usable(m)]
            result.discovery=scan.to_dict()
        else:
            addresses=list(dict.fromkeys(module_addresses))
            if any(type(a) is not int or not 0<=a<1<<64 for a in addresses):
                raise ValueError('module addresses outside 64-bit range')
            cap=runtime_budget.limits.max_candidates
            result.modules=[parse_moduledata(wrapped,a) for a in addresses[:cap]]
            result.discovery=dict(mode='specified_moduledata',scan_complete=len(addresses)<=cap,
                                  candidates=[m.to_dict() for m in result.modules])
        for module in result.modules:
            text=module.module.scalar('text') if module.module else None
            mapping=memory.find_mapping(text) if text is not None else None
            if mapping and mapping.is_file_backed and mapping.path:
                result.image_evidence.append(dict(module_address=module.address,text=text,path=mapping.path,
                    ranges=[dict(start=r.start,end=r.end,flags=r.flags) for r in memory.mappings
                            if r.is_file_backed and r.path==mapping.path]))
            functions=recover_functions(wrapped,module.address,limits=limits)
            result.function_reports.append(functions)
            for fn in functions.records:
                e=CatalogEntry(module.address,fn);result.entries[e.key]=e
            pc=recover_pc_metadata(wrapped,module.address,limits=limits)
            result.pc_reports[module.address]=pc
            for fn in pc.functions:
                entry=result.entries.get((module.address,fn['index']))
                if entry is None:continue
                stream=fn['streams'].get('pcfile',{})
                entry.source_complete=stream.get('status') in ('valid','absent') and not stream.get('issues')
                paths={}
                for interval in stream.get('intervals',[]):
                    source=interval.get('source_file',{})
                    if interval['start']<=entry.function.get('entry_pc',-1)<interval['end']:
                        entry.entry_source=source
                    if source.get('status')!='valid' or not source.get('value'):continue
                    path=source['value']
                    row=paths.setdefault(path,dict(path=path,intervals=[],evidence=source.get('evidence',{})))
                    row['intervals'].append([interval['start'],interval['end']])
                entry.source_paths=list(paths.values())
    except BudgetExceeded as exc:
        result.issues.append(str(exc))
    result.ambiguous=ambiguous_function_ranges(result.function_reports)
    return result
