"""Command objects and execution API clues, never evidence of completed exec.

Go os/exec.Cmd stores Path, Args, Dir and Process. Args are preserved as an
array; no shell interpretation, payload execution or environment expansion.
"""
EXEC_APIS=frozenset(('os.StartProcess','syscall.StartProcess','syscall.Exec',
    'os/exec.Command','os/exec.CommandContext','os/exec.(*Cmd).Start','os/exec.(*Cmd).Run',
    'os/exec.(*Cmd).Wait','os/exec.(*Cmd).Output','os/exec.(*Cmd).CombinedOutput'))


def extract_commands(index, flow, goroutines):
    rows=[]
    for view in index.named('exec.Cmd','os/exec'):
        k=view['id']
        fields=dict(path=index.text(k,('Path',)),argv=index.sequence(k,('Args',)),
                    directory=index.text(k,('Dir',)),pid=index.integer(k,('Process','Pid'),minimum=-1))
        rows.append(index.record('command_object',view,fields,package='os/exec',
            interpretation='configured_command; launch_or_success_not_proven'))
        if len(rows)>index.max_records:break
    for i,call in enumerate(flow.get('calls',())):
        if not index.take() or len(rows)>index.max_records:break
        name=((call.get('callee') or {}).get('name') or '').removesuffix('.abi0')
        if name not in EXEC_APIS or call.get('status')!='resolved' or call.get('target_kind')!='entry':continue
        rows.append(dict(id='command_api:'+str(i),kind='command_api_call',status='valid',fields={},source_views=[],
            name=name,caller=call.get('caller'),pc=call.get('address'),execution_proven=False,
            evidence_refs=[dict(file='../analysis/calls.json',pointer='/records/'+str(i))],issues=[],
            interpretation='static_code_reference',kernel_verified=False))
    for i,g in enumerate((goroutines.get('records') or {}).get('goroutines',())):
        for j,frame in enumerate(g.get('frames',())):
            if not index.take() or len(rows)>index.max_records:break
            fn=frame.get('function') or {};name=(fn.get('name') or '').removesuffix('.abi0')
            if name not in EXEC_APIS:continue
            rows.append(dict(id=f'command_frame:{i}:{j}',kind='command_api_frame',status=frame.get('status','partial'),
                name=name,source_views=[],fields={},execution_proven=False,kernel_verified=False,issues=[],
                context=dict(goid=g.get('goid'),goroutine_address=g.get('address'),frame_index=frame.get('index'),
                    pc=frame.get('raw_pc'),pc_kind=frame.get('pc_kind'),function=fn),
                evidence_refs=[dict(file='goroutines.json',pointer=f'/records/goroutines/{i}/frames/{j}')],
                interpretation='snapshot_API_frame; command_arguments_and_exec_success_not_proven'))
    result=index.report(rows,scope='typed_command_objects_static_API_calls_and_snapshot_frames')
    result['upstream']=dict(objects=index.status,code='complete' if flow.get('completion',{}).get('call_targets') is True else 'partial',
        goroutines=goroutines.get('status','unavailable'))
    if any(v!='complete' for v in result['upstream'].values()):
        result['status']='partial' if rows else 'unavailable' if index.status=='unavailable' and not flow else 'partial'
        result['issues'].append('command_sources_incomplete')
    return result
