"""Bounded presentation provenance; never recompute or promote taint findings."""
from collections import defaultdict
from copy import deepcopy
import re
from shared.analysis import AdvancedLimit, StageStatus


class EvidenceIndex:
    def __init__(self, irs, taint, calls, budget):
        self.wvalues=defaultdict(list);self.wpcs=defaultdict(list);self.findings=defaultdict(list)
        self.actions=defaultdict(list);self.witnesses=defaultdict(list);self.call_names={};self.issue=None
        names={ir.identity:ir.function['name'] for ir in irs}
        try:
            if taint is not None:
                for w in taint.witness_nodes:
                    budget.take('go_nodes');key=tuple(w['identity']);self.witnesses[key].append(w['id'])
                    self.wvalues[key,w['value']].append(w['id']);self.wpcs[key,w['pc']].append(w['id'])
                    a=w.get('call_action')
                    if a:
                        site=(tuple(a['caller']),a['pc']);self.wpcs[site].append(w['id'])
                        self.actions[site].append(dict(witness=w['id'],**deepcopy(a)))
                for i,f in enumerate(taint.findings):
                    budget.take('go_nodes');self.findings[tuple(f.get('identity',())),f.get('pc')].append(i)
            if calls is not None:
                for c in calls.call_context:
                    budget.take('go_nodes');key=tuple(c.get('summary_identity') or ())
                    if key in names:self.call_names[tuple(c['identity']),c['pc']]=names[key]
        except AdvancedLimit as exc:self.issue=str(exc)


def connect(function, ir, df, machine, index, *, budget):
    """Line references are provenance links, not claims of executed instructions."""
    total=sum(max(1,len(i.effects)) for i in ir.instructions)
    status=StageStatus(processing=False,coverage=False,convergence=df.status.convergence)
    result=dict(status=status.to_dict(),effects=[],edges=[],unprocessed_effects=total,
                unprocessed_edges=len(ir.edges),unmapped_witnesses=[],
                annotation_index=dict(status='partial' if index.issue else 'complete',
                    issues=[index.issue] if index.issue else [],
                    missing_annotations_are_not_absence=index.issue is not None),
                relation='static_provenance_not_execution_trace')
    if function.presentation:
        result['recovery']=deepcopy(function.presentation)
        result['machine_checkpoints']='analysis.json dataflow calls/returns; complete register and memory states retained'
    function.source_map=result
    # Shared call/taint annotations are optional to local instruction/SSA
    # provenance. Keep its links even when the annotation index is incomplete.
    if index.issue:status.issues.append('annotation_index_incomplete:'+index.issue)
    try:
        nodes={n.id:n for n in function.nodes};byblock=defaultdict(list);by_pc=defaultdict(list)
        producer=defaultdict(set);pc_evidence={i.pc:i.evidence for i in ir.instructions}
        for n in function.nodes:
            budget.take('go_rewrite_steps');byblock[n.data.get('block')].append(n);by_pc[n.data.get('pc')].append(n)
            for v in n.data.get('outputs',{}).values():producer[v].add(n.id)
        values=df.values;effect_lines=defaultdict(set);pc_lines=defaultdict(set);edge_lines=defaultdict(set)
        seen_witnesses=set();lines=function.text.splitlines();maps={r['line']:r for r in function.line_map}
        fallback_ops=defaultdict(list);fallback_edges=defaultdict(list)
        for op in machine['operations']:fallback_ops[op['pc']].append(op)
        for transfer in machine['transfers']:fallback_edges[transfer['edge']['source_block']].append(transfer)
        source_ids={f'op_{ins.pc:x}_{i}' for ins in ir.instructions for i in range(len(ins.effects))}
        source_ids.update(f'op_{ins.pc:x}_nop' for ins in ir.instructions if not ins.effects)
        header=machine.get('structure',{}).get('header');header_block=next((b for b in ir.blocks if b['start']==header),{})
        header_pcs=set(header_block.get('instructions',[]))
        branch_ops=[o for pc in header_pcs for o in fallback_ops[pc] if o['kind']=='branch']
        current_pc=None;current_block=None;new_maps=[]
        def roots(n):
            out=list(n.children)+list(n.data.get('outputs',{}).values())
            if n.kind=='load':out.append(n.data['value'])
            if n.kind=='call':out.extend(n.data.get('raw_state',{}).get('registers',{}).values())
            if n.kind=='return':
                out.extend(c['value'] for row in n.data.get('results',[]) for c in row['components'] if c.get('value'))
                if n.data.get('role')!='go_return':out.extend(n.data.get('raw_outputs',{}).values())
            return out
        for number,text in enumerate(lines,1):
            budget.take('go_nodes');row=deepcopy(maps.get(number,dict(line=number,node=None,origins=[])))
            selected=set();pending=[];pcs=set();edges=set();effects=set();wids=set();findings=set();actions=[]
            if function.mode=='machine_fallback':
                stripped=text.strip();marker=re.fullmatch(r'// PC (0x[0-9a-fA-F]+)',stripped)
                label=re.fullmatch(r'L_([0-9a-fA-F]+):',stripped)
                if marker:
                    current_pc=int(marker[1],16);pcs.add(current_pc)
                elif label:current_block=int(label[1],16);current_pc=None
                elif header is not None and stripped.startswith(('if (','} else {','while (')):
                    # Canonical machine regions explicitly own their condition;
                    # a previous body instruction is never its source.
                    for op in branch_ops:
                        pcs.add(op['pc']);effects.add(op['id']);pending.extend(op['dataflow_values'])
                elif 'goto L_' in stripped or stripped.startswith('boundary_transfer('):
                    target=re.search(r'goto L_([0-9a-fA-F]+)',stripped)
                    for tr in fallback_edges[current_block]:
                        e=tr['edge']
                        if target and e['destination_block']!=int(target[1],16):continue
                        edges.add(tr['index']);pcs.add(e['instruction'])
                        for op in fallback_ops[e['instruction']]:
                            if op['kind'] in ('branch','jump'):
                                effects.add(op['id']);pending.extend(op['dataflow_values'])
                elif current_pc is not None:
                    for op in fallback_ops[current_pc]:
                        if stripped==op['text'] or stripped in op['prestate']:
                            pcs.add(current_pc);effects.add(op['id']);pending.extend(op['dataflow_values'])
            else:
                if row.get('node') in nodes:selected.add(row['node'])
                for origin in row.get('origins',[]):
                    budget.take('go_rewrite_steps')
                    if origin.get('pc') is not None:
                        pcs.add(origin['pc'])
                        if 'ordinal' in origin:selected.add(f'op_{origin["pc"]:x}_{origin["ordinal"]}')
                    if 'block' in origin:
                        selected.update(n.id for n in byblock[origin['block']] if n.kind in ('branch','jump'))
                    if 'source_edge' in origin:
                        e=origin['source_edge'];edges.add(e);pcs.add(ir.edges[e]['instruction'])
                        selected.update(n.id for n in by_pc[ir.edges[e]['instruction']] if n.kind in ('branch','jump'))
                        pending.extend(c['source'] for c in function.presentation_cfg.get('edge_copies',{}).get(e,{}).get('copies',[]))
                    if origin.get('kind')=='entry_seed':pending.extend(c['source'] for c in function.presentation_cfg.get('entry_copies',[]))
                if text.lstrip().startswith('func '):
                    pending.extend(c['value'] for a in function.signature.get('arguments',[]) for c in a['components'] if c.get('value'))
                for ident in selected:
                    n=nodes.get(ident)
                    if n is not None:
                        if ident in source_ids:effects.add(ident)
                        pending.extend(roots(n));pcs.add(n.data['pc'])
            ssa=set()
            while pending:
                ident=pending.pop()
                if ident in ssa or ident not in values:continue
                budget.take('go_rewrite_steps');ssa.add(ident);v=values[ident]
                effects.update(producer[ident])
                if v.get('pc') is not None:pcs.add(v['pc'])
                # References and reads keep their own definitions; never expand
                # epochs/phi cycles into an invented execution history.
                if ident in function.value_variables or v['kind'] in ('load','phi','entry_memory','memory_write','memory_byte','unknown_memory'):continue
                if v['width']>0 or v['kind']=='unknown_effect':pending.extend(v.get('operands',[]))
            for ident in ssa:
                budget.take('go_rewrite_steps');wids.update(index.wvalues[function.identity,ident])
            for pc in pcs:
                budget.take('go_rewrite_steps');pc_lines[pc].add(number)
                wids.update(index.wpcs[function.identity,pc]);findings.update(index.findings[function.identity,pc]);actions.extend(index.actions[function.identity,pc])
                # call_resume is incorporated in the same explicit call-state result.
                if any(nodes.get(k) is not None and nodes[k].kind=='call' for k in selected):
                    effects.update(n.id for n in by_pc[pc] if n.kind=='call_resume')
            for ident in effects:effect_lines[ident].add(number)
            for ident in edges:edge_lines[ident].add(number)
            seen_witnesses.update(wids)
            budget.take('go_nodes',len(ssa)+len(effects)+len(wids)+len(findings)+len(actions))
            row.update(pcs=sorted(pcs),ir_effects=sorted(effects),ssa_values=sorted(ssa),
                evidence=sorted({pc_evidence[p] for p in pcs if pc_evidence.get(p)}),
                source_edges=sorted(edges),taint_witnesses=sorted(wids),taint_findings=sorted(findings),call_actions=actions,
                relation='static_provenance_not_execution_trace')
            new_maps.append(row)
            if function.mode!='machine_fallback':
                notes=[]
                if pcs:
                    display=sorted(pcs)
                    if function.presentation and len(display)>2:display=[display[0],display[-1]]
                    notes.append('PC '+', '.join(hex(p) for p in display))
                if wids:notes.append('taint '+', '.join(sorted(wids)))
                if findings:notes.append('findings '+', '.join(str(f) for f in sorted(findings)))
                names=sorted({index.call_names[function.identity,p] for p in pcs if (function.identity,p) in index.call_names})
                if names:notes.append('call '+', '.join(n.replace('\n',' ').replace('\r',' ') for n in names))
                # Presentation annotations are metadata, not recovered code.
                # Keeping the same lines preserves all PC/IR and byte links.
                row['annotations']=notes
        # Do not publish partial text with a stale line map on budget failure.
        function.text='\n'.join(lines);function.line_map=new_maps
        fallback=function.mode=='machine_fallback'
        folds=set() if fallback else {n for f in function.runtime_folds for n in f['nodes']}
        reachability_complete=df.status.convergence is True and df.status.processing
        inactive={pc for b in ir.blocks if b['start'] not in df.block_inputs for pc in b['instructions']} if reachability_complete else set()
        for ins in ir.instructions:
            for ordinal in range(len(ins.effects)) if ins.effects else (-1,):
                budget.take('go_nodes');ident=f'op_{ins.pc:x}_{ordinal}' if ordinal>=0 else f'op_{ins.pc:x}_nop'
                n=nodes.get(ident);mapped=sorted(effect_lines[ident]);kind=ins.effects[ordinal].kind if ordinal>=0 else 'nop'
                if ins.pc in inactive:representation='pruned_unreachable'
                elif ident in folds:representation='runtime_fold'
                elif mapped:representation='represented_or_referenced'
                elif fallback:representation='unmapped'
                elif n and n.data.get('suppressed')=='dead_pure':representation='omitted_dead_pure'
                elif n and n.data.get('suppressed')=='machine_checkpoint':representation='retained_in_machine_checkpoint'
                elif function.presentation and n and n.kind in ('set_register','set_flag'):representation='retained_in_machine_checkpoint'
                elif kind=='nop':representation='omitted_noop'
                elif kind in ('branch','jump') and function.regions:representation='structured_transfer'
                else:representation='unmapped'
                result['effects'].append(dict(id=ident,pc=ins.pc,ordinal=ordinal,evidence=ins.evidence,kind=kind,lines=mapped,representation=representation))
                result['unprocessed_effects']-=1
        retained=set(function.regions.get('edge_coverage',[])) if not fallback else set()
        machine_retained={t['index'] for t in machine['transfers']}-set(machine['omitted_edges'])
        pruned={tuple(r.get(k) for k in ('source_block','instruction','kind','destination_block')) for r in df.pruned_edges} if reachability_complete else set()
        for i,e in enumerate(ir.edges):
            budget.take('go_nodes');key=tuple(e.get(k) for k in ('source_block','instruction','kind','destination_block'))
            representation='pruned' if key in pruned or (reachability_complete and e['source_block'] not in df.block_inputs) else 'structured_transfer' if i in retained else 'machine_transfer' if fallback and i in machine_retained else 'unmapped'
            result['edges'].append(dict(source_edge=i,edge=deepcopy(e),lines=sorted(edge_lines[i] or pc_lines[e['instruction']]),representation=representation));result['unprocessed_edges']-=1
        result['unmapped_witnesses']=sorted(set(index.witnesses[function.identity])-seen_witnesses)
        status.processing=True;status.coverage=not any(r['representation']=='unmapped' for r in result['effects']+result['edges'])
        if not status.coverage:status.issues.append('unmapped_source_operations')
    except (AdvancedLimit,RecursionError) as exc:
        status.issues.append(str(exc) or 'source_map_depth_limit')
    result['status']=status.to_dict()
    if not status.complete:
        function.status.coverage=False
        function.status.issues.extend(i for i in status.issues if i not in function.status.issues)
