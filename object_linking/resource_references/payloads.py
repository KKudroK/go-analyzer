"""Recover retained buffer windows without calling readers or decoding payloads."""


def payload(index, root, path=()):
    head=index.observe(root,path);trail=list(head['source_views']);seen=set()
    for _ in range(12):
        if head['status'] not in ('valid','partial'):return head
        v=index.views[head['view_id']];k=v['id']
        if k in seen:
            head.update(value=None,status='partial',reason='payload_wrapper_cycle');return head
        seen.add(k)
        wrapper=next((field for name,pkg,field in [('io.nopCloser','io','Reader'),
            ('io.nopCloserWriterTo','io','Reader'),('http.body','net/http','src')]
            if index.matches(v,name,pkg)),None)
        if wrapper:
            head=index.observe(k,(wrapper,));trail+=head['source_views'];continue
        spec=next((spec for name,pkg,spec in [('bytes.Buffer','bytes',('buf','off',None)),
            ('bytes.Reader','bytes',('s','i',None)),('strings.Reader','strings',('s','i',None)),('bufio.Reader','bufio',('buf','r','w')),
            ('bufio.Writer','bufio',('buf',None,'n'))] if index.matches(v,name,pkg)),None)
        if spec is None:
            head.update(value=None,status='unavailable',reason='unsupported_body_reader; stream_not_read');return head
        data_name,lo_name,hi_name=spec
        string_buffer=v['type_name']=='strings.Reader'
        data=index.observe(k,(data_name,),kind=('string',) if string_buffer else ('slice','array'))
        raw_value=(index.views.get(data.get('view_id')) or {}).get('value') or {}
        length=raw_value.get('length') if isinstance(raw_value,dict) else None
        lo=index.integer(k,(lo_name,),maximum=(1<<63)-1) if lo_name else dict(value=0,status='valid',source_views=[])
        hi=index.integer(k,(hi_name,),maximum=(1<<63)-1) if hi_name else dict(value=length,status=data['status'],source_views=[])
        trail+=data['source_views']+lo['source_views']+hi['source_views']
        if any(x['status'] not in ('valid','partial') for x in (data,lo,hi)) or type(length) is not int:
            head.update(value=None,status='unavailable',reason='buffer_bounds_missing');return head
        start,end=lo['value'],hi['value']
        if v['type_name'] in ('strings.Reader','bytes.Reader') and type(start) is int and start>=0:
            start=min(start,length)  # Seek beyond EOF is a valid empty read window.
        if type(start) is not int or type(end) is not int or not 0<=start<=end<=length:
            head.update(value=None,status='invalid',reason='invalid_buffer_bounds');return head
        values=[];complete=head['status']=='valid' and all(x['status']=='valid' for x in (data,lo,hi)) and end-start<=1024
        string_bytes=bytes.fromhex(raw_value.get('bytes_hex') or '') if string_buffer else None
        for i in range(start,min(end,start+1024)):
            if string_buffer:
                values.append(string_bytes[i] if i<len(string_bytes) else None)
                complete=complete and i<len(string_bytes)
            else:
                b=index.observe(data['view_id'],(f'[{i}]',),kind=('uint8',));trail+=b['source_views']
                valid=b['status'] in ('valid','partial') and type(b['value']) is int and 0<=b['value']<=255
                values.append(b['value'] if valid else None)
                complete=complete and valid and b['status']=='valid'
        raw=bytes(values) if all(v is not None for v in values) else None
        fragments=[];at=0
        while at<len(values):
            if values[at] is None:at+=1;continue
            stop=at+1
            while stop<len(values) and values[stop] is not None:stop+=1
            fragments.append(dict(buffer_offset=start+at,bytes_hex=bytes(values[at:stop]).hex()));at=stop
        head.update(value=dict(bytes_hex=raw.hex() if raw is not None else None,fragments=fragments,
            declared_bytes=end-start,decoded_bytes=sum(v is not None for v in values),buffer_start=start,buffer_end=end,
            meaning='retained_buffer_window; not_complete_wire_payload'),status='valid' if complete else 'partial',
            reason=None if complete else 'buffer_partial_or_limited',source_views=list(dict.fromkeys(trail)),evidence_refs=index.refs(trail))
        return head
    head.update(value=None,status='partial',reason='payload_wrapper_depth_limit');return head


def headers(index, root):
    row=index.observe(root,('Header',),kind=('map',))
    if row['status'] not in ('valid','partial'):return row
    data=row['value'] or {};entries=data.get('entries',[]);values=[];trail=list(row['source_views'])
    complete=row['status']=='valid' and (data.get('nil') or data.get('enumeration_complete') is True) and len(entries)<=64
    for entry in entries[:64]:
        key=index.text(entry.get('key',{}).get('view_id'),())
        val=index.sequence(entry.get('value',{}).get('view_id'),limit=16)
        trail+=key['source_views']+val['source_views'];complete=complete and key['status']=='valid' and val['status']=='valid'
        values.append(dict(name=key['value'],values=val['value'],status='valid' if key['status']==val['status']=='valid' else 'partial'))
    row.update(value=values,status='valid' if complete else 'partial',source_views=list(dict.fromkeys(trail)),evidence_refs=index.refs(trail))
    return row
