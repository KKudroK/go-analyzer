"""Go 1.26 inline attribution, independent of physical frame unwinding."""
from bisect import bisect_right
import struct
from .reader import DecodeError,require
from .functions import source_table_bounds


def recover_inline(resolver,fn,pctab,quantum):
    result=dict(status='absent',intervals=[],records={},issues=[],max_depth=resolver.limits.max_inline_depth)
    try:
        data=fn.get('funcdata_addresses')
        pcdata=fn.get('pcdata_offsets')
        require(data is not None and pcdata is not None,'inline_auxiliary_unavailable',status='partial')
        if len(data)<=3 or data[3] is None:return result
        result.update(status='valid',tree_address=data[3])
        if len(pcdata)<=2 or not pcdata[2]:
            result['status']='absent';return result
        stream=resolver.decode(pcdata[2],pctab,quantum)
        result.update(status=stream.status,issues=list(stream.issues),stream_address=stream.address,terminated=stream.terminated)
        for row in stream.intervals:
            start,end=fn['entry_pc']+row.start,fn['entry_pc']+row.end
            require(any(a<=start<end<=b for a,b in fn['code_ranges']),'inline_pc_outside_function')
            require(row.value>=-1,'invalid_inline_index')
            resolver.take_interval()
            result['intervals'].append(dict(start=start,end=end,value=row.value,
                encoded_start=row.data_start,encoded_end=row.data_end))
        md=resolver.candidate.module
        bounds=(md.scalar('gofunc'),md.scalar('epclntab'));names=source_table_bounds(resolver.candidate,'funcnametab')
        for index in sorted({r['value'] for r in result['intervals'] if r['value']>=0}):
            try:
                require(index<resolver.limits.max_inline_records,'inline_record_limit',status='partial')
                address=data[3]+16*index
                raw=resolver.reader.read(address,16,bounds)
                funcid,name,parent,line=struct.unpack('<B3xiii',raw)
                require(0<=name<names[1]-names[0],'invalid_inline_name_offset',address=address)
                require(parent>=0,'negative_inline_parent',address=address)
                text=resolver.reader.cstring(names[0]+name,names)
                require(bool(text),'empty_inline_name',address=address)
                result['records'][str(index)]=dict(address=address,name=text,name_offset=name,
                    parent_pc=fn['entry_pc']+parent,parent_offset=parent,start_line=line,func_id=funcid)
            except DecodeError as exc:
                result['issues'].append(dict(exc.issue,index=index));result['status']='partial'
        if not result['intervals'] and stream.status not in ('absent',):result['status']='partial'
    except DecodeError as exc:
        result['issues'].append(exc.issue);result['status']=exc.issue['status']
    return result


def inline_at_pc(fn,pc,*,indexes=None):
    # Import lazily: source lookup and physical metadata have no inline dependency.
    from .pcmetadata import _stream_field
    inline=fn.get('inline',dict(status='partial',issues=[]))
    result=dict(status='valid',frames=[],reason=None,issues=inline.get('issues',[]),
        scope='logical_inline_attribution; not_additional_machine_frames')
    intervals=inline.get('intervals',[])
    if indexes is None:
        indexes={k:[r['start'] for r in fn['streams'][k]['intervals']] for k in ('pcfile','pcln')}
        indexes['inline']=[r['start'] for r in intervals]
    starts=indexes['inline']
    def index_at(value):
        if inline['status']=='absent':return -1
        i=bisect_right(starts,value)-1
        if i>=0 and value<intervals[i]['end']:return intervals[i]['value']
        return None
    current=pc;seen=set()
    for _ in range(inline.get('max_depth',64)):
        index=index_at(current)
        if index is None:
            padding=not result['frames'] and inline.get('terminated') and intervals and current>=intervals[-1]['end']
            result.update(status='unavailable' if padding else 'partial',reason='uncovered_pc' if padding else 'inline_pc_unavailable');break
        if index in seen:result.update(status='invalid',reason='inline_cycle');break
        seen.add(index)
        row=inline.get('records',{}).get(str(index)) if index>=0 else fn
        if row is None:result.update(status='partial',reason='inline_record_unavailable');break
        result['frames'].append(dict(kind='inlined' if index>=0 else 'physical',inline_index=index,
            name=row['name'],start_line=row.get('start_line'),tree_record_address=row.get('address'),
            source_file=_stream_field(fn['streams']['pcfile'],current,source_file=True,starts=indexes['pcfile']),
            source_line=_stream_field(fn['streams']['pcln'],current,starts=indexes['pcln']),
            parent_pc=row.get('parent_pc') if index>=0 else None))
        if index==-1:break
        current=row['parent_pc']
        if not any(a<=current<b for a,b in fn['code_ranges']):
            result.update(status='invalid',reason='inline_parent_outside_function');break
    else:result.update(status='partial',reason='inline_depth_limit')
    if result['status']=='valid' and any(f[k].get('status') in ('partial','invalid') for f in result['frames'] for k in ('source_file','source_line')):
        result.update(status='partial',reason='inline_source_partial')
    return result
