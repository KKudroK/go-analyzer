"""Project recovered views and roots into a bounded, evidence-linked graph."""

import json

class GraphLimit(ValueError):pass


def build_reference_graph(objects,roots,frame_links,*,frame_status='unavailable',max_nodes=100000,max_edges=200000,max_bytes=32*1024*1024):
    for value in (max_nodes,max_edges):
        if type(value) is not int or not 1<=value<=1000000:raise ValueError('invalid graph limit')
    if type(max_bytes) is not int or not 16384<=max_bytes<=48*1024*1024:raise ValueError('invalid graph byte limit')
    # Reserve envelope/root-list space and overcount indentation relative to the
    # pretty-printed artifacts writer. Keep every default graph CLI-loadable.
    used_bytes=16384
    def charge(row):
        nonlocal used_bytes
        raw=json.dumps(row,ensure_ascii=False,indent=2,allow_nan=False)
        cost=len(raw.encode())+8*(raw.count('\n')+1)+len(row['id'].encode())+32
        if used_bytes+cost>max_bytes:raise GraphLimit('reference_bytes_limit')
        used_bytes+=cost
    graph=dict(schema_version=1,status='complete',scope='recovered_snapshot_reference_candidates; not_execution_history',
        nodes=[],edges=[],roots=[],issues=[],paths_relative_to='artifact_directory')
    graph['upstream']=dict(objects=objects is not None and objects.complete,roots=roots is not None and roots.get('status')=='complete',frames=frame_status in ('complete','valid'))
    for name,complete in graph['upstream'].items():
        if not complete:graph['status']='partial';graph['issues'].append('upstream_'+name+'_partial')
    nodes={}
    view_index={view.id:(i,view) for i,view in enumerate(getattr(objects,'views',()))}
    def node(ident,**fields):
        if ident in nodes:return ident
        if len(nodes)>=max_nodes:raise GraphLimit('reference_nodes_limit')
        row=dict(id=ident,**fields);charge(row);nodes[ident]=row;graph['nodes'].append(row);return ident
    def edge(source,target,**fields):
        if len(graph['edges'])>=max_edges:raise GraphLimit('reference_edges_limit')
        row=dict(id='edge:'+str(len(graph['edges'])),source=source,target=target,**fields);charge(row);graph['edges'].append(row)
        if fields.get('confidence')=='partial':graph['status']='partial'
    def boundary(address,reason,ref):
        return node('boundary:'+str(len(nodes)),kind='boundary',address=address,extent=1,status='partial',boundary=True,
            label=reason or 'unrecovered_target',value=None,evidence_ref=ref)
    def ensure_view(key):
        ident='view:'+key
        if ident in nodes:return ident
        i,view=view_index[key];value=view.value
        preview=value[:256] if isinstance(value,str) else value if value is None or type(value) in (int,float,bool) else None
        return node(ident,kind='typed_view',address=view.view.address,extent=view.view.extent,status=view.status,boundary=False,
            label=view.type_name or view.kind or view.id,type_address=view.view.type_address,value=preview,
            value_status='preview' if isinstance(value,str) and len(value)>256 else 'artifact_reference' if preview is None and value is not None else 'available',
            evidence_ref=dict(file='objects.json',pointer='/records/views/'+str(i)))
    def link_targets(source,targets,address,*,confidence,path,ref,reason=None):
        found=False
        for target in dict.fromkeys(targets):
            if target not in view_index:continue
            ident=ensure_view(target)
            found=True
            partial=nodes[ident]['status']!='valid' or confidence=='partial'
            edge(source,ident,path=path,relationship='root_reference',confidence='partial' if partial else confidence,
                 status='partial' if partial else 'resolved',evidence_ref=ref)
        if not found:
            dest=boundary(address,reason,ref)
            edge(source,dest,path=path,relationship='root_reference',confidence='partial',status='unresolved',evidence_ref=ref)
    try:
        # Context roots and their directly referenced views are reserved before
        # bulk object edges can exhaust the serialized graph budget.
        for i,item in enumerate((roots or {}).get('roots',())):
            ref=dict(file='object_roots.json',pointer='/records/roots/'+str(i));source=item['source'];obj=item.get('object',{})
            ident=node('root:'+item['id'],kind='root',root_kind=item['kind'],address=source.get('address'),extent=8,status=item['status'],
                label=item['id'],target_address=item['target_address'],source=source,boundary=False,value=None,evidence_ref=ref)
            graph['roots'].append(ident)
            confidence='partial' if item['status']=='partial' else 'validated_layout' if obj.get('pointer_proven') or item['kind']=='allocation' else 'candidate'
            link_targets(ident,[v['view_id'] for v in obj.get('target_views',())],item['target_address'],confidence=confidence,path=item['kind'],ref=ref)
        for i,item in enumerate(frame_links):
            ref=dict(file='../relations.json',pointer='/frame_value_objects/'+str(i))
            ident=node('frame_value:'+item['observation_id'],kind='frame_value',address=(item.get('storage') or {}).get('address'),extent=8,
                status=item['status'],label=item['observation_id'],boundary=False,value=None,frame_id=item['frame_id'],
                goid=item['goid'],frame_index=item['frame_index'],raw_pc=item['raw_pc'],role=item['role'],evidence_ref=ref)
            graph['roots'].append(ident)
            partial=item['status'] not in ('valid','typed_view_match','address_only')
            link_targets(ident,item.get('target_views',()),item['target_address'],confidence='partial' if partial else 'validated_layout' if item.get('pointer_proven') else 'candidate',
                path=item['role'],ref=ref)
        for key in view_index:ensure_view(key)
        for i,item in enumerate(getattr(objects,'edges',())):
            source='view:'+item.source
            if source not in nodes:continue
            ref=dict(file='objects.json',pointer='/records/edges/'+str(i))
            target='view:'+item.target if item.target else None
            if target not in nodes:target=boundary(item.target_address,item.reason,ref)
            complete=item.status=='resolved' and nodes[source]['status']=='valid' and nodes[target]['status']=='valid'
            edge(source,target,path=item.path,relationship=item.relationship,basis=item.basis,
                status=item.status,reason=item.reason,confidence='validated_layout' if complete else 'partial',evidence_ref=ref)
    except GraphLimit as exc:
        graph['status']='partial';graph['issues'].append(str(exc))
    graph['usage']=dict(conservative_serialized_bytes=used_bytes,max_bytes=max_bytes,max_nodes=max_nodes,max_edges=max_edges)
    graph['counts']=dict(nodes=len(graph['nodes']),edges=len(graph['edges']),roots=len(graph['roots']),boundaries=sum(n['boundary'] for n in graph['nodes']))
    return graph
