"""Prevent machine summaries from shortcutting policy transfer points."""
from collections import defaultdict,deque
from .transfer import node_key


def guard_sanitized_calls(graph,resolver,owners,boundaries):
    # A machine summary has no knowledge of a caller's source/sanitizer policy.
    # Transitively affected register returns must cross the actual callee graph.
    parents=defaultdict(set)
    for caller,callee,event in resolver.call_events:parents[callee].add(caller)
    affected=set(owners);queue=deque(owners)
    while queue:
        callee=queue.popleft()
        for caller in parents[callee]:
            graph.budget.take('taint_steps')
            if caller not in affected:affected.add(caller);queue.append(caller)
    for caller,callee,event in resolver.call_events:
        graph.budget.take('taint_steps')
        if callee not in affected:continue
        outgoing=event.get('outgoing_state',{});precise=event.get('summary_status')=='modeled'
        for ident in outgoing.get('registers',{}).values():
            row=graph.nodes[node_key(caller,ident)]
            if precise:row['policy_call_return']=True
            else:row['analysis_valid']=False
        # Policy-aware writes need a memory-effect summary of their own. Keep
        # unproven summary bytes uncertain instead of bypassing the sanitizer.
        memory=[c['value'] for c in outgoing.get('cells',[])]+[outgoing.get('memory')]
        lost=False
        for ident in memory:
            row=graph.nodes.get(node_key(caller,ident))
            if row and row['pc']==event['pc'] and row.get('constant') is None:
                if row['kind']=='memory_write':
                    args=row.get('operands',[])
                    value=graph.nodes.get(node_key(caller,args[2])) if len(args)>2 else None
                    if value and value.get('constant') is not None:continue
                row['analysis_valid']=False;lost=True
        if lost:boundaries.append(dict(kind='sanitizer_summary_memory_unresolved',identity=list(caller),pc=event['pc']))
