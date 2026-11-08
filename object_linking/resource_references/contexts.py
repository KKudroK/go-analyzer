"""Bounded reverse graph paths connect snapshot resources to execution contexts."""
from collections import defaultdict, deque


def link_contexts(graph, categories, frame_functions=(), *, max_depth=16, max_steps=100000, max_links=5000, max_paths=32):
    for v,cap in ((max_depth,64),(max_steps,1000000),(max_links,50000),(max_paths,256)):
        if type(v) is not int or not 1<=v<=cap:raise ValueError('context budget outside bounds')
    result=dict(status='complete',records=[],coverage=[],issues=[],execution_proven=False,
        scope='paths_in_recovered_snapshot_graph; no_execution_or_resource_use_history')
    def limited(reason):
        result['status']='partial'
        if reason not in result['issues']:result['issues'].append(reason)
    if graph.get('status')!='complete':limited('upstream_graph_partial')
    nodes={n['id']:n for n in graph.get('nodes',())};reverse=defaultdict(list)
    for i,e in enumerate(graph.get('edges',())):
        if e['source'] in nodes and e['target'] in nodes:reverse[e['target']].append((i,e))
    frames=defaultdict(list)
    for f in frame_functions:frames[(f.get('goid'),f.get('frame_index'))].append(f)
    steps=0
    for category,report in categories.items():
        if report.get('status')!='complete':limited('upstream_'+category+'_'+report.get('status','unavailable'))
        for ordinal,resource in enumerate(report.get('records',())):
            if len(result['coverage'])>=max_links or len(result['records'])>=max_links:
                limited('context_links_limit');break
            starts=['view:'+s for s in dict.fromkeys(resource.get('source_views',())) if 'view:'+s in nodes]
            cover=dict(resource_id=resource['id'],category=category,status='not_found_in_recovered_graph',paths=0)
            result['coverage'].append(cover)
            queue=deque(((s,),()) for s in starts);seen_paths=set()
            while queue:
                if steps>=max_steps:limited('context_steps_limit');cover['status']='limited';break
                if cover['paths']>=max_paths or len(result['records'])>=max_links:
                    limited('context_paths_limit');cover['status']='limited';break
                steps+=1;path,edges=queue.popleft();last=path[-1];n=nodes[last]
                source=n.get('source') or {}
                context=None
                if n.get('kind')=='frame_value':context={k:n.get(k) for k in ('frame_id','goid','frame_index','raw_pc','role')}
                elif n.get('kind')=='root' and source.get('goid') is not None:
                    context=dict(source,frame_index=source.get('frame_index',0))
                if context is not None:
                    signature=tuple(e['id'] for _,e in edges)
                    if (last,signature) not in seen_paths:
                        seen_paths.add((last,signature));cover['paths']+=1
                        if cover['status']!='limited':cover['status']='linked'
                        confidence='partial' if resource.get('status')!='valid' else 'validated_layout'
                        rank={'validated_layout':0,'candidate':1,'partial':2}
                        confidence=max([confidence,resource.get('confidence','validated_layout')]+[e.get('confidence','partial') for _,e in edges],key=lambda x:rank.get(x,2))
                        matches=frames.get((context.get('goid'),context.get('frame_index')),[])
                        fn=matches[0] if len(matches)==1 else None
                        result['records'].append(dict(id=category+':context:'+str(len(result['records'])),
                            resource_id=resource['id'],category=category,status='partial' if confidence=='partial' else 'linked',
                            context=context,function=fn,confidence=confidence,execution_proven=False,
                            node_ids=list(reversed(path)),edge_ids=[e['id'] for _,e in reversed(edges)],
                            evidence_refs=[dict(file='reference_graph.json',pointer='/records/edges/'+str(i)) for i,_ in reversed(edges)]+
                            [dict(file=category+'.json',pointer='/records/'+str(ordinal))]))
                    continue
                # Count both visited nodes and examined edges. Aliased nodes can
                # be revisited through distinct paths, so a node-only budget is
                # insufficient to bound repeated high-indegree expansions.
                for i,e in reverse[last]:
                    if steps>=max_steps:limited('context_steps_limit');cover['status']='limited';break
                    steps+=1
                    if e['source'] in path:continue
                    if len(edges)>=max_depth:limited('context_depth_limit');cover['status']='limited';break
                    if len(queue)+steps>=max_steps:limited('context_steps_limit');cover['status']='limited';break
                    queue.append((path+(e['source'],),edges+((i,e),)))
            if steps>=max_steps:break
    result['usage']=dict(steps=steps,max_steps=max_steps,max_depth=max_depth,max_links=max_links,max_paths=max_paths)
    return result
