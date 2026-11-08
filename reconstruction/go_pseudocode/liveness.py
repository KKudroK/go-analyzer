"""Bounded liveness over final ordered operands, not historical may-dependencies."""
from .protocol import return_protocol

def roots(function):
    result=[]
    protocols={n.id:return_protocol(function,n) for n in function.nodes if n.kind=='return'}
    protocol_loads={v for v in protocols.values() if v is not None}
    for node in function.nodes:
        if node.kind=='load' and node.data['value'] in protocol_loads:continue
        if node.effects and not (node.kind=='return' and protocols[node.id] is not None):result.extend(node.children)
        if node.kind=='return':
            if protocols[node.id] is not None:
                for row in node.data.get('results',[]):
                    result.extend(c['value'] for c in row['components'] if c.get('value'))
                    result.extend(c['value'] for c in row.get('cells',[]))
            else:
                result.extend(v for v in (node.data.get('return_pc'),node.data.get('caller_sp')) if v)
                result.extend(node.data.get('raw_outputs',{}).values())
        if node.kind=='call':result.extend(node.data.get('raw_state',{}).get('registers',{}).values())
    return result


def live_values(function,*,budget):
    todo=roots(function);live=set()
    while todo:
        ident=todo.pop()
        if ident in live:continue
        budget.take('go_rewrite_steps');live.add(ident)
        if ident in function.values:todo.extend(function.values[ident].get('operands',[]))
    return live
