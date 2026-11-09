"""Build ordered statements from explicit final effect bindings, never union deps."""
from copy import deepcopy
from shared.analysis import AdvancedLimit
from .models import GoFunction,GoNode


def build_function(ir,df,*,budget):
    if ir.identity!=df.identity or ir.session_token!=df.session_token:raise ValueError('Go builder input/session mismatch')
    result=GoFunction(ir.identity,ir.session_token,df.revision,ir.function['name'],ir.function['entry_pc'])
    result.source_status=deepcopy(ir.source_status)
    result.source_cfg=deepcopy(dict(blocks=ir.blocks,edges=ir.edges));result.presentation_cfg=deepcopy(result.source_cfg)
    result.status.convergence=df.status.convergence
    if ir.source_status.get('budget_events'):return result.fallback('cfg_budget_exceeded')
    if df.status.convergence is not True:
        return result.fallback('dataflow_not_converged' if df.iterations else 'dataflow_not_started')
    if not ir.status.processing or not df.status.processing:return result.fallback('incomplete_instruction_or_control_flow')
    if not df.bindings_status.complete:return result.fallback('incomplete_effect_or_phi_bindings')
    active=set(df.block_inputs);instructions={i.pc:i for i in ir.instructions}
    expected={(pc,j) for b in ir.blocks if b['start'] in active for pc in b['instructions'] if pc in instructions for j in range(len(instructions[pc].effects))}
    if not expected<=set(df.effect_bindings):return result.fallback('missing_effect_binding')
    if any(v['kind']=='phi' and v['id'] not in df.phi_inputs for v in df.values.values()):return result.fallback('missing_phi_binding')
    try:
        for ident,value in df.values.items():
            budget.take('go_nodes');result.values[ident]=deepcopy(value)
        result.phi_inputs=deepcopy(df.phi_inputs);result.pruned_edges=deepcopy(df.pruned_edges)
        for block in ir.blocks:
            if block['start'] not in active:
                result.omitted.append(dict(block=block['start'],reason='not_reached_by_final_dataflow'));continue
            for pc in block['instructions']:
                ins=instructions[pc];bindings=[df.effect_bindings[pc,j] for j in range(len(ins.effects))]
                # Do not hoist a newly encountered faultable read over a prior
                # committed effect. Such shapes retain the explicit machine IR.
                seen_loads=set();committed=False
                for binding in bindings:
                    if committed and set(binding['loads'])-seen_loads:return result.fallback('intra_instruction_memory_order_unmodeled')
                    seen_loads.update(binding['loads'])
                    if binding['kind'] in ('write_memory','call','call_resume','barrier'):committed=True
                origins=[dict(pc=pc,ordinal=b['ordinal'],evidence=ins.evidence) for b in bindings]
                # Materialize all real IR load events before any instruction commit.
                loads=list(dict.fromkeys(v for b in bindings for v in b['loads']))
                for ident in loads:
                    budget.take('go_nodes');v=df.values[ident]
                    result.nodes.append(GoNode('load','load_'+ident,v['width'],children=list(v['operands'][:1]),
                        origins=deepcopy(origins),effects=['memory_read'],data=dict(value=ident,pc=pc,block=block['start'])))
                for b in bindings:
                    budget.take('go_nodes');kind=b['kind'];children=[v for v in (b['expression'],b['address']) if v is not None]
                    effects=[] if kind in ('set_register','set_flag','nop') else [kind]
                    result.nodes.append(GoNode(kind,f'op_{pc:x}_{b["ordinal"]}',b['width'],children=children,
                        origins=[dict(pc=pc,ordinal=b['ordinal'],evidence=ins.evidence)],effects=effects,data=dict(deepcopy(b),block=block['start'],mnemonic=ins.mnemonic)))
                if not bindings:
                    budget.take('go_nodes');result.nodes.append(GoNode('nop',f'op_{pc:x}_nop',origins=[dict(pc=pc,ordinal=-1,evidence=ins.evidence)],data=dict(pc=pc,block=block['start'])))
        result.status.processing=True;result.status.coverage=ir.status.coverage and df.status.coverage
    except AdvancedLimit as exc:return result.fallback(str(exc))
    return result
