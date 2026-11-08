"""PC-specific Go source locations and SP deltas; no stack unwinding or PC adjustment."""
from bisect import bisect_right
from dataclasses import dataclass, field

from runtime_discovery.moduledata import parse_moduledata
from .functions import recover_functions, source_table_bounds
from .models import Limits
from .pcvalue import decode_pcvalue
from .reader import Reader, DecodeError, require, slice_bounds


@dataclass
class PCMetadataQuery:
    pc: int
    status: str
    function: dict | None
    fields: dict
    report_complete: bool
    reason: str | None = None

    inline: dict = field(default_factory=dict)

    def to_dict(self):
        return dict(inline=self.inline,pc=self.pc,status=self.status,function=self.function,fields=self.fields,
                    report_complete=self.report_complete,reason=self.reason,
                    pc_kind='instruction_pc; no_return_address_adjustment')


@dataclass
class PCMetadataReport:
    module_address: int
    expected_count: int | None
    functions: list
    issues: list
    source_complete: bool
    capture_complete: bool
    read_bytes: int = 0
    interval_count: int = 0
    stream_decode_count: int = 0
    _index: list = field(default_factory=list,repr=False)
    _starts: list = field(default_factory=list,repr=False)
    _max_ends: list = field(default_factory=list,repr=False)
    _stream_starts: dict = field(default_factory=dict,repr=False)
    _inline_indexes: dict = field(default_factory=dict,repr=False)

    @property
    def complete(self):
        return self.source_complete and not self.issues and all(f['status']=='valid' and f.get('inline',{}).get('status') not in ('partial','invalid') for f in self.functions)

    def build_index(self):
        self._index=sorted((a,b,i) for i,f in enumerate(self.functions) for a,b in f['code_ranges'] if a<b)
        self._starts=[a for a,_,_ in self._index]
        self._max_ends=[]
        largest=0
        for _,end,_ in self._index:
            largest=max(largest,end);self._max_ends.append(largest)
        self._stream_starts={(i,k):[r['start'] for r in stream['intervals']]
                             for i,f in enumerate(self.functions) for k,stream in f['streams'].items()}

        self._inline_indexes={i:dict(pcfile=self._stream_starts[i,'pcfile'],pcln=self._stream_starts[i,'pcln'],
            inline=[r['start'] for r in f.get('inline',{}).get('intervals',[])]) for i,f in enumerate(self.functions)}

    def to_dict(self):
        counts={state:sum(s['status']==state for f in self.functions for s in f['streams'].values())
                for state in ('valid','absent','partial','invalid')}
        return dict(layout_profile='go1.26-linux-amd64',detected_go_version=None,
                    scope='pcsp,pcfile,pcln; instruction_PCs; inline_attribution; no_stack_unwinding',
                    module_address=self.module_address,expected_count=self.expected_count,
                    processed_count=len(self.functions),complete=self.complete,source_complete=self.source_complete,
                    capture_complete=self.capture_complete,read_bytes=self.read_bytes,
                    interval_count=self.interval_count,stream_decode_count=self.stream_decode_count,
                    stream_counts=counts,functions=self.functions,issues=self.issues)


def _field(value=None,*,status='valid',reason=None,raw_value=None,evidence=None):
    return dict(value=value,status=status,reason=reason,raw_value=raw_value,evidence=evidence or {})


def _error_field(exc):
    return _field(status=exc.issue['status'],reason=exc.issue['code'],evidence=exc.issue)


def _rank(statuses):
    return 'invalid' if 'invalid' in statuses else 'partial' if 'partial' in statuses else 'valid'


class _Resolver:
    def __init__(self,memory,candidate,functions,limits):
        self.memory,self.candidate,self.functions,self.limits=memory,candidate,functions,limits
        self.reader=Reader(memory,limits)
        self.reader.used=functions.read_bytes
        self.cache={}
        self.paths={}
        self.report=PCMetadataReport(candidate.address,functions.expected_count,[],[],
                                     functions.complete,memory.capture_complete)
        self.report.issues.extend(functions.issues)

    def take_interval(self):
        require(self.report.interval_count < self.limits.max_pc_intervals,
                'pc_interval_limit',status='partial')
        self.report.interval_count+=1

    def decode(self,offset,pctab,quantum):
        key=(self.candidate.address,pctab,offset,quantum)
        if key in self.cache:return self.cache[key]
        remaining=self.limits.max_pc_intervals-self.report.interval_count
        require(offset==0 or remaining>0,'pc_interval_limit',status='partial')
        stream=decode_pcvalue(self.reader,pctab_bounds=pctab,offset=offset,pc_quantum=quantum,
                              max_steps=min(self.limits.max_pc_steps,max(1,remaining)),
                              max_stream_bytes=self.limits.max_pc_stream_bytes)
        self.report.stream_decode_count+=1
        if stream.status in ('valid','absent'):self.cache[key]=stream
        return stream

    def file(self,fn,index,cutab,filetab):
        if index < 0:
            return _field(status='unavailable',reason='unknown_value',raw_value=index)
        meta=fn['metadata']
        cu=meta['cu_offset']
        if cu==0xffffffff:return _field(status='unavailable',reason='unknown_compilation_unit')
        if isinstance(cutab,DecodeError):
            return _error_field(cutab)
        try:
            element=cu+index
            require(element < (cutab[1]-cutab[0])//4,'file_index_outside_cutab')
            address=cutab[0]+element*4
            offset=self.reader.integer(address,4,cutab)
            evidence=dict(cu_offset=cu,file_index=index,cutab_index=element,
                          cutab_address=address,filetab_offset=offset)
            if offset==0xffffffff:
                return _field(status='unavailable',reason='unknown_file_offset',raw_value=offset,evidence=evidence)
            if isinstance(filetab,DecodeError):
                return _error_field(filetab)
            require(offset < filetab[1]-filetab[0],'file_offset_outside_filetab',address=filetab[0]+offset)
            path_address=filetab[0]+offset
            evidence['filetab_address']=path_address
            if path_address not in self.paths:
                self.paths[path_address]=self.reader.cstring(path_address,filetab)
            path=self.paths[path_address]
            require(bool(path),'empty_source_path',address=path_address)
            return _field(path,evidence=evidence)
        except DecodeError as exc:return _error_field(exc)

    def stream(self,fn,kind,pctab,cutab,filetab,quantum):
        result=dict(offset=None,address=None,status='partial',terminated=False,projected_complete=False,
                    bytes_consumed=0,intervals=[],issues=[])
        try:
            require(fn.get('metadata') is not None,'missing_func_metadata',status='partial')
            offset=fn['metadata'][kind]
            result.update(offset=offset,address=pctab[0]+offset)
            decoded=self.decode(offset,pctab,quantum)
            result.update(status=decoded.status,terminated=decoded.terminated,
                          bytes_consumed=decoded.bytes_consumed,issues=list(decoded.issues))
            entry=fn['entry_pc']
            require(entry is not None,'missing_function_entry',status='partial')
            for row in decoded.intervals:
                start,end=entry+row.start,entry+row.end
                require(0 <= start < end <= 1<<64,'pc_address_overflow')
                covered=sum(max(0,min(end,b)-max(start,a)) for a,b in fn['code_ranges'])
                require(covered==end-start,'pc_interval_outside_function',address=start,size=end-start)
                self.take_interval()
                evidence=dict(stream_address=decoded.address,encoded_start=row.data_start,encoded_end=row.data_end,
                              pc_start=start,pc_end=end)
                semantic=_field(row.value,raw_value=row.value,evidence=evidence)
                if row.value == -1:
                    semantic=_field(status='unavailable',reason='unknown_value',raw_value=-1,evidence=evidence)
                elif kind in ('pcfile','pcln') and row.value < -1:
                    semantic=_field(status='invalid',reason='negative_source_value',raw_value=row.value,evidence=evidence)
                elif kind=='pcln' and row.value==0:
                    semantic=_field(status='unavailable',reason='unknown_line',raw_value=0,evidence=evidence)
                interval=dict(start=start,end=end,value=row.value,field=semantic)
                if kind=='pcfile':
                    interval['source_file']=(self.file(fn,row.value,cutab,filetab)
                                             if semantic['status']=='valid' else dict(semantic))
                result['intervals'].append(interval)
                bad=[v for v in (semantic,interval.get('source_file',{})) if v.get('status') in ('invalid','partial')]
                result['issues'].extend(dict(code=v['reason'],status=v['status'],evidence=v['evidence']) for v in bad)
            result['projected_complete']=decoded.terminated
            result['status']=_rank([result['status']]+[i['status'] for i in result['issues']]) if result['status']!='absent' else 'absent'
        except DecodeError as exc:
            result['issues'].append(exc.issue)
            result['status']=_rank([result['status'],exc.issue['status']])
        return result

    def run(self):
        try:
            require(self.candidate.header is not None and self.candidate.header.header_valid,'missing_pcheader',status='partial')
            md=self.candidate.module
            pctab=slice_bounds(md,'pctab')
            # File-path metadata is independent of the PC/SP and line streams.
            source_tables={}
            for name in ('cutab','filetab'):
                try:
                    source_tables[name]=source_table_bounds(self.candidate,name)
                except DecodeError as exc:
                    source_tables[name]=exc
                    self.report.issues.append(exc.issue)
            cutab,filetab=source_tables['cutab'],source_tables['filetab']
            quantum=self.candidate.header.header.min_lc
            for fn in self.functions.records:
                item=dict(index=fn['index'],name=fn['name'],entry_pc=fn['entry_pc'],
                          code_ranges=fn['code_ranges'],function_status=fn['status'],
                          start_line=(fn.get('metadata') or {}).get('start_line'),streams={},source_intervals=[],issues=[])
                self.report.functions.append(item)
                for kind in ('pcsp','pcfile','pcln'):
                    item['streams'][kind]=self.stream(fn,kind,pctab,cutab,filetab,quantum)
                try:
                    _merge_sources(item,self.take_interval)
                except DecodeError as exc:item['issues'].append(exc.issue)
                item['status']=_rank([fn['status']]+[s['status'] for s in item['streams'].values()]+[i['status'] for i in item['issues']])
                from .inline import recover_inline
                item['inline']=recover_inline(self,fn,pctab,quantum)
                if self.report.interval_count>=self.limits.max_pc_intervals or self.reader.used>=self.limits.max_read_bytes:
                    code='pc_interval_limit' if self.report.interval_count>=self.limits.max_pc_intervals else 'read_budget'
                    if len(self.report.functions)<len(self.functions.records):
                        self.report.issues.append(DecodeError(code,status='partial').issue)
                    break
        except DecodeError as exc:self.report.issues.append(exc.issue)
        self.report.read_bytes=self.reader.used
        self.report.build_index()
        return self.report


def _stream_field(stream,pc,*,source_file=False,starts=None):
    intervals=stream['intervals']
    starts=starts if starts is not None else [r['start'] for r in intervals]
    index=bisect_right(starts,pc)-1
    if index>=0 and pc<intervals[index]['end']:
        return intervals[index]['source_file' if source_file else 'field']
    if stream['status']=='absent':return _field(status='unavailable',reason='stream_absent')
    # Source-path failures in a completed PC stream do not alter padding coverage.
    if stream['projected_complete'] and (not intervals or pc>=intervals[-1]['end']):
        return _field(status='unavailable',reason='uncovered_pc')
    status=stream['status'] if stream['status'] in ('partial','invalid') else 'unavailable'
    return _field(status=status,reason='stream_'+status if status!='unavailable' else 'uncovered_pc',
                  evidence=dict(stream_address=stream['address'],issues=stream['issues']))


def _merge_sources(item,take):
    files,lines=item['streams']['pcfile'],item['streams']['pcln']
    boundaries=set(v for s in (files,lines) for row in s['intervals'] for v in (row['start'],row['end']))
    boundaries.update(v for pair in item['code_ranges'] for v in pair)
    ordered=sorted(boundaries)
    file_starts=[r['start'] for r in files['intervals']];line_starts=[r['start'] for r in lines['intervals']]
    for start,end in zip(ordered,ordered[1:]):
        if not any(a<=start<end<=b for a,b in item['code_ranges']):continue
        take()
        item['source_intervals'].append(dict(start=start,end=end,
            source_file=_stream_field(files,start,source_file=True,starts=file_starts),
            source_line=_stream_field(lines,start,starts=line_starts)))


def recover_pc_metadata(memory,module_address,*,limits=None):
    limits=limits or Limits()
    candidate=parse_moduledata(memory,module_address)
    functions=recover_functions(memory,module_address,limits=limits)
    return _Resolver(memory,candidate,functions,limits).run()


def lookup_pc(report,pc):
    return _lookup_pc(report,pc,report.complete)


def lookup_pcs(report,pcs):
    """Query many instruction PCs without rescanning report completion per PC."""
    complete=report.complete
    for pc in pcs:
        yield _lookup_pc(report,pc,complete)


def _lookup_pc(report,pc,complete):
    if type(pc) is not int or not 0<=pc<1<<64:raise ValueError('PC must be inside the 64-bit address space')
    matches=set();i=bisect_right(report._starts,pc)-1
    while i>=0 and report._max_ends[i]>pc:
        start,end,index=report._index[i]
        if start<=pc<end:matches.add(index)
        i-=1
    if not matches:return PCMetadataQuery(pc,'unavailable',None,{},complete,'function_not_found')
    if len(matches)>1:return PCMetadataQuery(pc,'invalid',None,{},complete,'ambiguous_function_ranges')
    index=matches.pop();fn=report.functions[index]
    fields={}
    for name,kind,source_file in [('sp_delta','pcsp',False),('file_index','pcfile',False),
                                 ('source_file','pcfile',True),('source_line','pcln',False)]:
        fields[name]=_stream_field(fn['streams'][kind],pc,source_file=source_file,
                                   starts=report._stream_starts[index,kind])
    states=[v['status'] for v in fields.values()]
    status=_rank(states)
    if status=='valid' and any(v['reason']=='uncovered_pc' for v in fields.values()):
        status='unavailable' if all(v['status']=='unavailable' for v in fields.values()) else 'partial'
    identity={k:fn[k] for k in ('index','name','entry_pc','function_status','start_line')}
    identity['module_address']=report.module_address
    from .inline import inline_at_pc
    return PCMetadataQuery(pc,status,identity,fields,complete,inline=inline_at_pc(fn,pc,indexes=report._inline_indexes[index]))
