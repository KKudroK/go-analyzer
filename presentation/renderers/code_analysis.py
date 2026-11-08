"""Readable machine-level IR and generated SSA IDs; JSON retains full evidence."""
def expression(e):
    if e is None:return ''
    if e.op=='reg':return e.name
    if e.op=='const':return hex(e.value)
    if e.op=='load':return f'load{e.width}({expression(e.args[0])})'
    args=', '.join(expression(a) for a in e.args)
    params='' if e.value is None else f', bit={e.value}'
    return f'{e.op}{e.width}({args}{params})'

def write_text(report,stream):
    print(f'Go code analysis — {report.stage} — complete={report.complete}',file=stream)
    print('Static possible dependencies; generated IDs; no execution history or source variable names.',file=stream)
    if report.stage=='pseudocode':
        if report.go_pseudocode is not None:
            print('Go-like pseudocode; generated names; original source=false; executable source=false.',file=stream)
            print('Pseudocode status: '+str(report.go_pseudocode.status.to_dict()),file=stream)
            for row in report.go_pseudocode.functions:
                print(f'\n{row.name} @ 0x{row.entry_pc:x}',file=stream);print(row.text,file=stream)
                if row.status.issues:print('// partial: '+', '.join(row.status.issues),file=stream)
        else:
            print('Pseudocode status: '+str(report.pseudocode.status.to_dict()),file=stream)
            for row in report.pseudocode.functions:
                print(f'\n{row["name"]} @ 0x{row["entry_pc"]:x}',file=stream);print(row['text'],file=stream)
        if report.taint is not None:write_taint(report.taint,stream)
        return
    if report.stage=='taint':write_taint(report.taint,stream);return
    for row in report.functions:
        ir=row['ir'];df=row['dataflow']
        print(f"\n{ir.function['name']} @ 0x{ir.function['entry_pc']:x}",file=stream)
        print('IR status: '+str(ir.status.to_dict()),file=stream)
        for ins in ir.instructions:
            print(f'  0x{ins.pc:x} {ins.mnemonic}',file=stream)
            for e in ins.effects:
                if e.kind in ('set_register','set_flag'):s=f'{e.target} := {expression(e.expr)}'
                elif e.kind=='write_memory':s=f'store{e.width}({expression(e.address)}, {expression(e.expr)})'
                elif e.kind=='read_memory':s=f'read{e.width}({expression(e.address)})'
                else:s=e.kind+' '+expression(e.expr)+((' '+str(e.extra)) if e.kind in ('barrier','call_resume') else '')
                print('    '+s,file=stream)
        if df is not None:
            print('Data-flow status: '+str(df.status.to_dict()),file=stream)
            for value in df.values.values():
                at='' if value['pc'] is None else f" @0x{value['pc']:x}"
                fact=hex(value['constant']) if value['constant'] is not None else str(value['address']) if value['address'] else 'unknown'
                print(f"  {value['id']}{at}: {value['kind']}({', '.join(value['dependencies'])}) => {fact}",file=stream)
            for b in df.boundaries:print(f"  boundary 0x{b['pc']:x}: {b['kind']} / {b['reason']}",file=stream)

    if report.interprocedural is not None:
        calls=report.interprocedural
        print(f'\nCall analysis revision={calls.revision}, converged={calls.converged}',file=stream)
        for row in calls.signatures.records.values():
            if row.status!='unavailable':print(f'  signature {row.identity}: {row.status}, ABI={row.abi}',file=stream)
        for row in calls.call_context:
            print(f"  call 0x{row['pc']:x}: roles={row['roles']}, summary={row.get('summary_status','unknown')}, model={row.get('runtime_model','none')}",file=stream)
        for frame in calls.observations['items']:
            print(f"  snapshot G={frame['goid']} frame={frame['frame_index']} PC=0x{frame['raw_pc']:x}",file=stream)
            for value in frame['values']:print(f"    {value['role']}[{value['index']}] {value['storage']} = {value['value']} ({value['status']})",file=stream)


def write_taint(report,stream):
    print('Taint status: '+str(report.status.to_dict()),file=stream)
    print('Explicit-flow candidates; witnesses are dependencies, not execution traces.',file=stream)
    for f in report.findings:
        pc='unresolved' if f.get('pc') is None else hex(f['pc'])
        print(f"  sink {f['sink']} @ {pc}: {f['status']}, labels={f.get('labels',[])}, witnesses={f.get('witnesses',[])}",file=stream)
    for row in report.unresolved:print('  unresolved: '+str(row),file=stream)
