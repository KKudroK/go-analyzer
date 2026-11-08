"""Go 1.26 os.Process and exec.Cmd.Process references (src/os/exec.go).

Pid is in the application's PID namespace. Linux handles are pidfds, not PIDs.
Objects may have been constructed without launching a process.
"""

def extract_processes(index):
    commands={}
    for command in index.named('exec.Cmd','os/exec'):
        proc,trail,reason=index.locate(command['id'],('Process',))
        if not reason and index.matches(proc,'os.Process','os'):
            commands.setdefault(proc['id'],[]).append(command['id'])
    rows=[]
    for view in index.named('os.Process','os'):
        k=view['id']
        pid=index.integer(k,('Pid',),minimum=-1)
        state=index.integer(k,('state','v'),maximum=2)
        handle=index.integer(k,('handle','handle'))
        fields=dict(pid=pid,state=state,pidfd=handle)
        row=index.record('process',view,fields,package='os',command_views=commands.get(k,[]),
            pid_namespace='runtime_process_namespace_unresolved',
            process_state={0:'ready',1:'done',2:'released'}.get(state['value'],'unknown'),
            handle_kind='linux_pidfd',existence_verified=False)
        row['evidence_refs']+=index.refs(row['command_views'])
        rows.append(row)
        if len(rows)>index.max_records:break
    return index.report(rows,scope='recovered_os_Process_objects_and_Cmd_references; no_kernel_task_or_liveness_validation')
