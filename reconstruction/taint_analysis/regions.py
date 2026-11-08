"""Rebase policy payload regions through proven machine call-entry relations."""
from dataclasses import replace
from collections import deque
from .transfer import node_key,position

def connect_regions(graph,resolver,initial,boundaries):
    queue=deque(initial);known={};seen_edges=set();reported=set()
    def register(binding,root):
        tag=(binding.rule['id'],binding.identity,binding.memory)
        known[tag]=(binding,root)
    for binding,root in initial:register(binding,root)
    def add(binding,root,identity,epoch,base,offset,size,uncertain,action,pc):
        region=replace(binding,identity=identity,pc=pc,nodes=[],memory=(base,offset,size,epoch))
        tag=(region.rule['id'],identity,region.memory)
        if tag not in known:
            proxy=graph.virtual(identity,pc,'policy_source');known[tag]=(region,proxy);queue.append((region,proxy))
        proxy=known[tag][1];edge=(root,proxy,action,uncertain)
        if edge not in seen_edges:
            seen_edges.add(edge);graph.edge(root,proxy,uncertain=uncertain,kind='call_payload_'+action[0],action=action)
    def survivors(binding,current,exclude=None):
        base,offset,size,origin=binding.memory;values=[]
        for i in range(size):
            graph.budget.take('taint_steps');at=offset+i
            if exclude and exclude[0]==base and exclude[1]<=at<exclude[1]+8:continue
            weak=graph.reaches_memory(binding.identity,current,origin,(base,at))
            if weak is not None:values.append((at,weak or bool(exclude and exclude[0]!=base)))
        runs=[]
        for at,weak in values:
            if runs and runs[-1][0]+runs[-1][1]==at and runs[-1][2]==weak:
                a,n,w=runs[-1];runs[-1]=(a,n+1,w)
            else:runs.append((at,1,weak))
        return runs
    while queue:
        binding,root=queue.popleft();graph.memory_source(binding,root)
        base,offset,size,origin=binding.memory
        for caller,callee,event in resolver.call_events:
            graph.budget.take('taint_steps')
            if callee not in resolver.reports:continue
            incoming=event.get('incoming_state',{});outgoing=event.get('outgoing_state',{});entry=resolver.entry_state(callee)
            sp=position(event.get('callee_sp',{}));site=(caller,event['pc'],callee)
            if caller==binding.identity and incoming.get('memory') and entry.get('memory'):
                for start,length,weak in survivors(binding,incoming['memory'],sp):
                    mappings=[]
                    if base=='absolute':mappings.append(('absolute',start))
                    if sp and sp[0]==base:mappings.append(('entry_sp',start-sp[1]))
                    for name,ident in incoming.get('registers',{}).items():
                        if name=='rsp':continue
                        pos=position(graph.nodes[node_key(caller,ident)])
                        if pos and pos[0]==base:mappings.append(('input_register:'+name,start-pos[1]))
                    for target,delta in set(mappings):add(binding,root,callee,entry['memory'],target,delta,length,weak,('enter',site),resolver.catalog[callee]['entry_pc'])
                    if not mappings and (binding.rule['id'],caller,event['pc']) not in reported:
                        reported.add((binding.rule['id'],caller,event['pc']));boundaries.append(dict(kind='payload_relation_unknown',identity=list(caller),pc=event['pc']))
            if callee==binding.identity and outgoing.get('memory'):
                for ret in resolver.reports[callee].returns:
                    for start,length,weak in survivors(binding,ret['state']['memory']):
                        pos=None
                        if base=='entry_sp':pos=sp
                        elif base=='absolute':pos=('absolute',0)
                        elif base.startswith('input_register:'):
                            ident=incoming.get('registers',{}).get(base.split(':',1)[1]);pos=position(graph.nodes.get(node_key(caller,ident),{}))
                        if pos is not None:add(binding,root,caller,outgoing['memory'],pos[0],pos[1]+start,length,weak,('return',site),event['pc'])
                        elif (binding.rule['id'],caller,event['pc'],'return') not in reported:
                            reported.add((binding.rule['id'],caller,event['pc'],'return'))
                            boundaries.append(dict(kind='returning_payload_relation_unknown',identity=list(caller),pc=event['pc'],source=binding.rule['id']))
