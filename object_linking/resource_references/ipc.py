"""User-side IPC references; kernel endpoints and cross-process peers unknown."""
from bisect import bisect_right


def extract_ipc(index, files, sockets, mappings):
    rows=[];readers={};writers={}
    for name,field,target in [('io.PipeReader',('pipe',),readers),('io.PipeWriter',('r','pipe'),writers)]:
        for view in index.named(name,'io'):
            pipe,_,reason=index.locate(view['id'],field)
            if not reason and index.matches(pipe,'io.pipe','io'):target.setdefault(pipe['id'],[]).append(view['id'])
    for view in index.named('io.pipe','io'):
        fields={n:index.observe(view['id'],(n,)) for n in ('wrCh','rdCh','done')}
        row=index.record('memory_pipe',view,fields,package='io',reader_views=readers.get(view['id'],[]),
            writer_views=writers.get(view['id'],[]),cross_process_proven=False,channel_state='not_recovered')
        row['evidence_refs']+=index.refs(row['reader_views']+row['writer_views']);rows.append(row)
        if len(rows)>index.max_records:break
    for source in files['records']:
        name=source['fields']['path']['value']
        if name not in ('|0','|1'):continue
        rows.append(dict(source,id='pipe_fd:'+source['id'],kind='pipe_fd',confidence='candidate',
            direction='read' if name=='|0' else 'write',cross_process_proven=False,
            issues=source['issues']+['stored_os_Pipe_label_is_not_kernel_pipe_identity']))
    for source in sockets['records']:
        if source['kind']=='socket' and any((source['fields'][k]['value'] or {}).get('family')=='unix' for k in ('local','remote')):
            rows.append(dict(source,id='unix_ipc:'+source['id'],kind='unix_socket',cross_process_proven=False))
    # Explicit is_shared comes from the validated PodDump manifest, not PT_LOAD.
    ranges=[]
    for ordinal,m in enumerate((mappings.get('records') or {}).get('mappings',())):
        if not index.take():break
        if m.get('is_shared') is not True:continue
        lo,hi=m.get('start'),m.get('end')
        if type(lo) is not int or type(hi) is not int or not 0<=lo<hi<=1<<64:continue
        if len(rows)>=index.max_records:
            index.issues.append('semantic_record_limit');break
        row=dict(id=f'shared_mapping:{lo:x}',kind='shared_mapping',status='valid',source_views=[],fields=dict(mapping=dict(
            value=dict(m),status='valid',source_views=[],evidence_refs=[dict(file='mappings.json',pointer=f'/records/mappings/{ordinal}')])),
            evidence_refs=[dict(file='mappings.json',pointer=f'/records/mappings/{ordinal}')],issues=[],
            kernel_verified=False,execution_proven=False,cross_process_proven=False)
        rows.append(row);ranges.append((lo,hi,row))
    ranges.sort(key=lambda r:r[0]);starts=[r[0] for r in ranges]
    for view in index.views.values():
        if not index.take():break
        if not view or view.get('status')=='invalid':continue
        value=view.get('value') or {}
        pointer=value.get('data_address') if view.get('kind') in ('string','slice') and isinstance(value,dict) else value.get('address') if view.get('kind')=='ptr' and isinstance(value,dict) else None
        if type(pointer) is not int:continue
        n=bisect_right(starts,pointer)-1
        if n>=0 and pointer<ranges[n][1]:
            row=ranges[n][2];row['source_views'].append(view['id'])
            if view['status']!='valid':row['status']='partial'
    for _,_,row in ranges:row['evidence_refs']+=index.refs(row['source_views'])
    return index.report(rows,scope='Go_memory_pipes_Unix_socket_refs_pipe_label_candidates_and_manifest_shared_mapping_refs; peers_unresolved')
