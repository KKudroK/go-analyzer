"""Bounded forward/reverse queries over a saved snapshot graph, without rereading memory."""
from collections import defaultdict,deque


def query_paths(graph,source,target,*,reverse=False,max_depth=16,max_nodes=10000,max_paths=100,max_steps=100000):
    for name,value,ceiling in (('max_depth',max_depth,128),('max_nodes',max_nodes,100000),('max_paths',max_paths,10000),('max_steps',max_steps,1000000)):
        if type(value) is not int or not 1<=value<=ceiling:raise ValueError(name+' outside bounded range')
    if type(reverse) is not bool:raise ValueError('invalid direction')
    if not isinstance(graph,dict) or graph.get('schema_version')!=1:raise ValueError('unsupported reference graph')
    raw_nodes,raw_edges=graph.get('nodes'),graph.get('edges')
    if not isinstance(raw_nodes,list) or not isinstance(raw_edges,list) or len(raw_nodes)>1000000 or len(raw_edges)>1000000:raise ValueError('invalid graph size')
    nodes={};edges={};adj=defaultdict(list)
    for row in raw_nodes:
        if not isinstance(row,dict) or not isinstance(row.get('id'),str) or row['id'] in nodes:raise ValueError('duplicate or invalid node')
        address=row.get('address');extent=row.get('extent',0)
        if address is not None and (type(address) is not int or not 0<=address<1<<64 or type(extent) is not int or not 0<=extent<=1<<64 or address+extent>1<<64):raise ValueError('invalid node address')
        nodes[row['id']]=row
    for row in raw_edges:
        if (not isinstance(row,dict) or not isinstance(row.get('id'),str) or row['id'] in edges
            or not isinstance(row.get('source'),str) or not isinstance(row.get('target'),str)
            or row.get('source') not in nodes or row.get('target') not in nodes or row.get('confidence') not in ('validated_layout','candidate','partial')):raise ValueError('invalid graph edge')
        edges[row['id']]=row
        a,b=(row['target'],row['source']) if reverse else (row['source'],row['target'])
        adj[a].append((b,row['id']))
    def select(value):
        if isinstance(value,str) and value in nodes:return [value]
        try:address=int(value,0) if isinstance(value,str) else value
        except ValueError:raise ValueError('selector must be a node ID or integer address') from None
        if type(address) is not int or not 0<=address<1<<64:raise ValueError('invalid selector address')
        result=[key for key,n in nodes.items() if n.get('address') is not None and n['address']<=address<n['address']+max(1,n.get('extent',0))]
        if not result:raise ValueError('no recovered node matches selector')
        return result
    sources,targets=select(source),select(target);target_set=set(targets)
    result=dict(status='not_found_in_recovered_graph',paths=[],selected_sources=sources,selected_targets=targets,
        direction='reverse' if reverse else 'forward',search_complete=True,graph_complete=graph.get('status')=='complete',
        graph_issues=graph.get('issues',[]),issues=[],execution_history=False,scope='paths_in_recovered_graph; absence_is_not_proof_of_no_reference')
    queue=deque();scheduled=0
    def limited(reason):
        result['search_complete']=False
        if reason not in result['issues']:result['issues'].append(reason)
    for ident in sources:
        if scheduled>=max_nodes:limited('query_nodes_limit');break
        queue.append(((ident,),()));scheduled+=1
    visited=0;steps=0;stopped=False
    while queue:
        path,links=queue.popleft();visited+=1;last=path[-1]
        choices=[]
        for n,e in adj[last]:
            if steps>=max_steps:
                limited('query_steps_limit');stopped=True;break
            steps+=1
            if n not in path:choices.append((n,e))
        if last in target_set:
            ranks={'validated_layout':0,'candidate':1,'partial':2}
            confidence=max((edges[e]['confidence'] for e in links),key=ranks.get,default='identity_only')
            if any(nodes[n].get('boundary') or nodes[n].get('status') in ('partial','invalid','unsupported') for n in path):confidence='partial'
            result['paths'].append(dict(hops=len(links),nodes=[nodes[n] for n in path],edges=[edges[e] for e in links],confidence=confidence))
            if len(result['paths'])>=max_paths:
                if queue or choices:limited('query_paths_limit')
                break
        if stopped:break
        if len(links)>=max_depth:
            if choices:limited('query_depth_limit')
            continue
        for nxt,edge in choices:
            if scheduled>=max_nodes:limited('query_nodes_limit');break
            queue.append((path+(nxt,),links+(edge,)));scheduled+=1
    if result['paths']:result['status']='found'
    elif not result['search_complete']:result['status']='partial'
    result['usage']=dict(visited=visited,scheduled=scheduled,max_depth=max_depth,max_nodes=max_nodes,max_paths=max_paths,max_steps=max_steps,steps=steps)
    return result
