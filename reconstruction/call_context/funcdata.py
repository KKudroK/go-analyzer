"""Exact Go1.26 FUNCDATA/PCDATA evidence. Never a function signature table."""
import json,struct
from functools import lru_cache
from importlib.resources import files
from shared.analysis import AdvancedLimit
from shared.runtime_state import BudgetExceeded
from shared.runtime_state.reader import read_evidence,bytes_at
from runtime_recovery.runtime_metadata.reader import DecodeError,require,slice_bounds
from runtime_recovery.runtime_metadata.pcvalue import decode_pcvalue

@lru_cache(maxsize=1)
def abi_profile():return json.loads(files('reconstruction.call_context').joinpath('data/go1.26.0-linux-amd64.json').read_text())

class MetadataReader:
    def __init__(self,memory,budget,work,bounds):self.memory=memory;self.budget=budget;self.work=work;self.bounds=bounds;self.evidence=[]
    def read(self,address,size,bounds=None):
        bounds=self.bounds if bounds is None else bounds
        require(type(address) is int and type(size) is int and 0<=address<1<<64 and size>=0 and address+size<=1<<64,'metadata_range_overflow')
        require(bounds[0]<=address and address+size<=bounds[1],'outside_funcdata_range',address=address,size=size)
        if size==0:return b''
        self.work.take('funcdata_bytes',size)
        evidence=read_evidence(self.memory,address,size,budget=self.budget);self.evidence.append(evidence.to_dict())
        raw=bytes_at(evidence,address,size)
        if raw is None:raise DecodeError('missing_metadata_bytes',status='partial',address=address,size=size,gaps=evidence.gaps)
        return raw
    def integer(self,address,size,bounds=None,signed=False):return int.from_bytes(self.read(address,size,bounds),'little',signed=signed)

def section(action):
    try:return dict(status='valid',issues=[],**action())
    except DecodeError as exc:return dict(status=exc.issue['status'],issues=[exc.issue])
    except (AdvancedLimit,BudgetExceeded) as exc:return dict(status='partial',issues=[dict(code=str(exc))])
    except ValueError as exc:return dict(status='invalid',issues=[dict(code=str(exc))])

def decode_arg_info(reader,address):
    slots=[];operators=[];depth=0;cursor=0;truncated=False
    while cursor<abi_profile()['trace_args_max_len']:
        op=reader.integer(address+cursor,1);cursor+=1
        if op==255:
            require(depth==0,'unterminated_arg_aggregate');return dict(slots=slots,operators=operators,truncated=truncated,bytes_consumed=cursor)
        if op>=240:
            operators.append(dict(offset=cursor-1,opcode=op))
            if op==254:depth+=1;require(depth<=5,'arg_aggregate_depth')
            elif op==253:depth-=1;require(depth>=0,'arg_aggregate_underflow')
            elif op in (252,251):truncated=True
            else:raise DecodeError('unknown_arg_info_opcode')
        else:
            size=reader.integer(address+cursor,1);cursor+=1
            require(size in (0,1,2,4,8),'invalid_arg_component_size')
            slots.append(dict(offset=op,size=size,depth=depth,live=None,basis='traceback_component_offset; type_unknown'))
    raise DecodeError('arg_info_length_limit',status='partial')

def recover_argument_metadata(memory,function,module,pc,*,profile,budget,work,gc_pc=None):
    gc_pc=pc if gc_pc is None else gc_pc
    result=dict(pc=pc,gc_pc=gc_pc,gc_selection_basis='candidate_continuation_pc; liveness_unproven',
                function_index=function['index'],claims_signature=False,claims_variable_names=False,
                status='valid',issues=[],evidence=[])
    if profile.id!=abi_profile()['profile']:raise ValueError('unsupported argument metadata profile')
    ranges=function.get('code_ranges',[]);offset=0;relative=None
    for lo,hi in ranges:
        if lo<=pc<hi:relative=offset+pc-lo;break
        offset+=hi-lo
    if relative is None:result.update(status='invalid',issues=[dict(code='pc_outside_function')]);return result
    mod=module.module
    bounds=(mod.scalar('gofunc'),mod.scalar('epclntab'))
    if any(v is None for v in bounds) or not 0<bounds[0]<bounds[1]:
        result.update(status='partial',issues=[dict(code='missing_funcdata_bounds')]);return result
    reader=MetadataReader(memory,budget,work,bounds);addresses=function.get('funcdata_addresses',[])
    def data(name):
        i=abi_profile()['funcdata'][name];return addresses[i] if i<len(addresses) else None
    streams={}
    def pcvalue(name,selection_pc=None):
        selected_relative=relative
        if selection_pc is not None:
            total=0;selected_relative=None
            for lo,hi in ranges:
                if lo<=selection_pc<hi:selected_relative=total+selection_pc-lo;break
                total+=hi-lo
            if selected_relative is None:raise DecodeError("gc_pc_outside_function",status="partial")
        index=abi_profile()['pcdata'][name];offsets=function.get('pcdata_offsets',[]);off=offsets[index] if index<len(offsets) else 0
        if not off:return dict(status='absent',value=None,issues=[])
        if off not in streams:
            pctab=slice_bounds(mod,'pctab');quantum=module.header.header.min_lc
            streams[off]=decode_pcvalue(reader,pctab_bounds=pctab,offset=off,pc_quantum=quantum)
        stream=streams[off]
        for interval in stream.intervals:
            if interval.start<=selected_relative<interval.end:
                return dict(status='valid',value=interval.value,data_start=interval.data_start,data_end=interval.data_end,issues=list(stream.issues))
        return dict(status='partial',value=None,issues=list(stream.issues)+[dict(code='pcdata_value_unavailable')])
    def requested(name,callback):
        address=data(name)
        result[name]=dict(status='absent',issues=[]) if address is None else section(lambda:dict(address=address,**callback(address)))
    requested('arg_info',lambda a:decode_arg_info(reader,a))
    result['arg_live_index']=section(lambda:dict(selection=pcvalue('arg_live_index')))
    selected=result['arg_live_index'].get('selection',{});live_index=selected.get('value')
    slots=result['arg_info'].get('slots',[])
    def live(address):
        start=reader.integer(address,1);tracked=[s for s in slots if s['offset']>=start]
        if selected.get('status')!='valid':raise DecodeError('arg_liveness_index_unavailable',status='partial')
        require(live_index==-1 or live_index>0,'invalid_arg_live_index')
        if result['arg_info']['status']!='valid':raise DecodeError('arg_info_required_for_liveness',status='partial')
        raw=b'' if live_index==-1 else reader.read(address+live_index,(len(tracked)+7)//8)
        return dict(index=live_index,start_offset=start,bitmap_hex=raw.hex(),all_live=live_index==-1)
    requested('arg_live',live)
    if result['arg_live']['status']=='valid':
        info=result['arg_live'];raw=bytes.fromhex(info['bitmap_hex']);i=0
        for slot in slots:
            if slot['offset']<info['start_offset']:slot['live']=True
            else:
                slot['live']=info['all_live'] or bool(raw[i//8]&(1<<(i%8)));i+=1
            slot['liveness_basis']='compiler_arg_spill_liveness_at_pc'
    map_selection=section(lambda:dict(selection=pcvalue('stack_map_index',gc_pc)))
    result['stack_map_index']=map_selection
    def pointers(address):
        n,bits=struct.unpack('<ii',reader.read(address,8))
        require(0<=n<=65536 and 0<=bits<=65536,'pointer_map_size_limit')
        selection=map_selection.get('selection',{})
        if selection.get('status') not in ('valid','absent'):raise DecodeError('stack_map_index_unavailable',status='partial')
        idx=selection.get('value');idx=0 if idx in (None,-1) else idx
        require(0<=idx<n,'pointer_map_index_outside_table')
        work.take('metadata_records',bits)
        size=(bits+7)//8;raw=reader.read(address+8+idx*size,size)
        return dict(count=n,bits=bits,index=idx,pointer_offsets=[i*8 for i in range(bits) if raw[i//8]&(1<<(i%8))],bitmap_hex=raw.hex(),basis='GC_pointer_positions_only')
    for name,key in (('args_pointer_maps','args_pointer_map'),('locals_pointer_maps','locals_pointer_map')):
        requested(name,pointers);result[key]=result.pop(name)
    def objects(address):
        n=reader.integer(address,8);require(n<=65536,'stack_objects_count_limit')
        work.take('metadata_records',n)
        raw=reader.read(address+8,n*16);records=[];rodata=mod.scalar('rodata')
        for i in range(n):
            off,size,ptr,delta=struct.unpack_from('<iiiI',raw,i*16)
            require(size>=0 and 0<=ptr<=size and ptr%8==0,'invalid_stack_object_record')
            require(rodata is not None and 0<=rodata+delta<1<<64,'invalid_stack_object_gcdata')
            gc=rodata+delta;count=ptr//8
            work.take('metadata_records',count)
            bitmap=reader.read(gc,(count+7)//8,(0,1<<64))
            records.append(dict(offset=off,origin='varp' if off<0 else 'argp',size=size,pointer_bytes=ptr,
                gcdata_address=gc,pointer_offsets=[j*8 for j in range(count) if bitmap[j//8]&(1<<(j%8))]))
        return dict(records=records)
    requested('stack_objects',objects)
    result['evidence']=reader.evidence
    for key,value in result.items():
        if isinstance(value,dict) and value.get('status') not in (None,'valid','absent'):
            result['issues'].append(dict(section=key,status=value['status'],issues=value.get('issues',[])))
    if result['issues']:result['status']='partial'
    return result
