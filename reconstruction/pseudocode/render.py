"""Render pre-state expressions and ordered commits with explicit CFG boundaries."""
import json
from collections import defaultdict
from shared.analysis import AdvancedLimit
from reconstruction.taint_analysis.solve import check_revision
from .models import PseudocodeReport
from .structure import recognize


def expression(e,budget):
    if e is None:return ''
    budget.take('pseudocode_nodes')
    if e.op=='reg':return 'reg_'+e.name
    if e.op=='const':return f'u{e.width}({hex(e.value)})'
    args=[expression(a,budget) for a in e.args]
    if e.op=='load':return f'mem{e.width}[{", ".join(args)}]'
    if e.value is not None:args.append('bit='+str(e.value))
    if e.name is not None:args.append('mode='+json.dumps(e.name))
    return f'{e.op}{e.width}({", ".join(args)})'


def recover_pseudocode(ir_reports,dataflow_reports,calls=None,taint=None,*,budget):
    token,revision=check_revision(ir_reports,dataflow_reports,calls,{'scope':'local'})
    if taint is not None and (taint.session_token!=token or taint.revision!=revision):raise ValueError('mixed taint session/revision')
    report=PseudocodeReport(token,revision);call_rows=defaultdict(dict)
    if calls:
        for c in calls.call_context:call_rows[tuple(c['identity'])][c['pc']]=c
    taint_at=defaultdict(list)
    if taint:
        for w in taint.witness_nodes:taint_at[tuple(w['identity']),w['pc']].append(w['id'])
    stage_budget=budget
    for ir in ir_reports:
        budget=stage_budget.for_function(ir.identity)
        starts=[b['start'] for b in ir.blocks];pcs=[i.pc for i in ir.instructions]
        if len(starts)!=len(set(starts)) or len(pcs)!=len(set(pcs)):raise ValueError('duplicate pseudocode block/instruction')
        df=dataflow_reports[ir.identity];row=dict(identity=list(ir.identity),name=ir.function['name'],entry_pc=ir.function['entry_pc'],
            operations=[],transfers=[],structure={'kind':'labels','reason':'not_processed'},text='',omitted_pcs=list(pcs),omitted_edges=list(range(len(ir.edges))),
            status=dict(processing=False,coverage=False,convergence=df.status.convergence,issues=[]))
        report.functions.append(row);opby=defaultdict(list);vars_at=defaultdict(list);temps={};consumed=set();lines=[]
        try:
            for v in df.values.values():
                budget.take('pseudocode_nodes');vars_at[v['pc']].append(v['id'])
            for ins in ir.instructions:
                pending=[];commits=[]
                for idx,e in enumerate(ins.effects):
                    budget.take('pseudocode_nodes');prefix=f'v_{ins.pc:x}_{idx}';reads=[]
                    for field in ('expr','address'):
                        value=getattr(e,field)
                        if value is not None:
                            name=prefix+'_'+field;reads.append(f'{name} = {expression(value,budget)};');temps[ins.pc,idx,field]=name
                    val=temps.get((ins.pc,idx,'expr'),'unknown');addr=temps.get((ins.pc,idx,'address'),'unknown')
                    if e.kind in ('set_register','set_flag'):text=f'reg_{e.target} = {val};'
                    elif e.kind=='write_memory':text=f'mem{e.width}[{addr}] = trunc{e.width}({val});'
                    elif e.kind=='read_memory':text=f'// read{e.width}[{addr}] (pre-state)'
                    elif e.kind=='call':
                        c=call_rows[ir.identity].get(ins.pc,{})
                        text=f'machine_call({val}); // summary={c.get("summary_status","unknown")} roles={c.get("roles","unknown")}'
                    elif e.kind=='call_resume':
                        c=call_rows[ir.identity].get(ins.pc,{})
                        text=('apply_verified_call_summary();' if c.get('summary_status')=='modeled' else 'unknown_call_effects(registers, memory, SP);')
                    elif e.kind=='return':text=f'machine_return({val}); // raw machine state, no inferred result type'
                    elif e.kind=='branch':text=f'// conditional transfer: {val}'
                    elif e.kind=='jump':text=f'// machine jump: {val}'
                    elif e.kind=='barrier':text='opaque_effects('+json.dumps(e.extra,sort_keys=True)+');'
                    else:text=e.kind+'('+val+');'
                    op=dict(id=f'op_{ins.pc:x}_{idx}',pc=ins.pc,evidence=ins.evidence,effect_index=idx,kind=e.kind,
                        prestate=reads,text=text,dataflow_values=vars_at[ins.pc],taint_witnesses=taint_at[ir.identity,ins.pc])
                    row['operations'].append(op);opby[ins.pc].append(op);pending.extend(reads);commits.append(text)
                # A supported NOP still has an instruction/PC mapping.
                if not ins.effects:
                    budget.take('pseudocode_nodes')
                    row['operations'].append(dict(id=f'op_{ins.pc:x}_nop',pc=ins.pc,evidence=ins.evidence,effect_index=-1,kind='nop',prestate=[],text='noop;',dataflow_values=[],taint_witnesses=[]))
                    opby[ins.pc].append(row['operations'][-1])
                consumed.add(ins.pc)
            row['omitted_pcs']=[p for p in pcs if p not in consumed]
            evidence={i.pc:i.evidence for i in ir.instructions}
            for idx,edge in enumerate(ir.edges):
                budget.take('pseudocode_nodes');row['transfers'].append(dict(index=idx,pc=edge['instruction'],evidence=evidence.get(edge['instruction']),edge=edge))
            row['omitted_edges']=[];row['structure']=recognize(ir,budget)
            blockmap={b['start']:b for b in ir.blocks}
            def emit_block(start,indent=''):
                for pc in blockmap[start]['instructions']:
                    ops=opby[pc]
                    if not ops:lines.append(indent+f'unknown_instruction(0x{pc:x});');continue
                    lines.append(indent+f'// PC 0x{pc:x}')
                    # All expression reads precede any effect commit (e.g. xchg / flags).
                    for op in ops:
                        lines.extend(indent+s for s in op['prestate'])
                    lines.extend(indent+op['text'] for op in ops)
            structure=row['structure'];kind=structure['kind']
            def condition(header):
                for pc in reversed(blockmap[header]['instructions']):
                    for op in opby[pc]:
                        if op['kind']=='branch':return temps[pc,op['effect_index'],'expr']
                return 'unknown_condition'
            if kind=='if_else':
                emit_block(structure['header']);lines.append('if ('+condition(structure['header'])+') {')
                emit_block(structure['then_block'],'  ');lines.append('} else {');emit_block(structure['else_block'],'  ');lines.append('}');emit_block(structure['exit'])
            elif kind=='loop':
                lines.append('while (true) {');emit_block(structure['header'],'  ');cond=condition(structure['header'])
                lines.append('  if ('+('' if structure['exit_on_true'] else '!')+cond+') break;');emit_block(structure['body'],'  ');lines.append('}');emit_block(structure['exit'])
            else:
                for start in starts:
                    lines.append(f'L_{start:x}:');emit_block(start,'  ')
                    edges=[e for e in ir.edges if e['source_block']==start]
                    cond=condition(start)
                    for e in edges:
                        if e['status']=='resolved' and e['destination_block'] in blockmap:
                            target=f'goto L_{e["destination_block"]:x};'
                            prefix=f'if ({cond}) ' if e['kind']=='taken' else f'if (!{cond}) ' if e['kind'] in ('fallthrough','not_taken') and cond!='unknown_condition' else ''
                            lines.append('  '+prefix+target)
                        else:lines.append('  boundary_transfer('+json.dumps(e,sort_keys=True)+');')
                    if not edges and not any(o['kind']=='return' for pc in blockmap[start]['instructions'] for o in opby[pc]):lines.append('  boundary_transfer("no_verified_successor");')
            row['text']='\n'.join(lines)
            row['status'].update(processing=ir.status.processing,coverage=ir.status.coverage and df.status.coverage,
                issues=list(dict.fromkeys(ir.status.issues+df.status.issues)))
            if any(e['status']!='resolved' or e['destination_block'] not in blockmap for e in ir.edges):
                row['status']['coverage']=False;row['status']['issues'].append('open_cfg_boundary')
        except (AdvancedLimit,RecursionError) as exc:
            reason=str(exc) if isinstance(exc,AdvancedLimit) else 'expression_depth_limit'
            row['status']['issues'].append(reason);report.status.issues.append(reason)
            row['omitted_pcs']=[p for p in pcs if p not in consumed];row['omitted_edges']=list(range(len(row['transfers']),len(ir.edges)))
            retained=defaultdict(list)
            for op in row['operations']:retained[op['pc']].append(op)
            partial=[]
            for pc,ops in retained.items():
                partial.append(f'// PC 0x{pc:x}')
                for op in ops:partial.extend(op['prestate'])
                partial.extend(op['text'] for op in ops)
            row['text']='\n'.join(partial)+'\n// output incomplete: '+reason
    report.status.processing=bool(report.functions) and all(r['status']['processing'] for r in report.functions)
    report.status.coverage=bool(report.functions) and all(r['status']['coverage'] for r in report.functions)
    report.status.convergence=all(r['status']['convergence'] is True for r in report.functions)
    return report
