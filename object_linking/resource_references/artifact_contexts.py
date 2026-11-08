"""Attach command/network clues to objects, frames and code owners separately."""
from .contexts import link_contexts


def link_artifacts(graph, categories, frame_functions=(), *, max_links=5000):
    result=link_contexts(graph,categories,frame_functions,max_links=max_links)
    sources={(category,r['id']):r for category,report in categories.items() for r in report.get('records',())}
    rank={'validated_layout':0,'candidate':1,'partial':2}
    for link in result['records']:
        link['artifact_id']=link.pop('resource_id');link['basis']='snapshot_object_reference_path'
        source=sources[(link['category'],link['artifact_id'])]
        link['confidence']=max((link['confidence'],source.get('confidence','validated_layout')),key=lambda x:rank.get(x,2))
    for category,report in categories.items():
        for ordinal,source in enumerate(report.get('records',())):
            if source.get('kind') not in ('command_api_call','command_api_frame'):continue
            if len(result['records'])>=max_links:
                result['status']='partial';result['issues'].append('artifact_context_links_limit');break
            context=source.get('context')
            fn=(context or {}).get('function') or {}
            identity=source.get('caller') or ([fn['module_address'],fn['index']] if 'module_address' in fn and 'index' in fn else None)
            result['records'].append(dict(id=f'{category}:direct:{ordinal}',artifact_id=source['id'],category=category,
                status='linked' if source.get('status')=='valid' else 'partial',function_identity=identity,context=context,
                confidence='validated_layout' if source.get('status')=='valid' else 'partial',execution_proven=False,
                basis='snapshot_API_frame' if context else 'static_code_owner',pc=source.get('pc'),
                evidence_refs=[dict(file=category+'.json',pointer='/records/'+str(ordinal))]+source.get('evidence_refs',[])))
    result['scope']='command_and_network_artifacts_only; sensitive_classification_deferred; snapshot_relations_not_history'
    return result
