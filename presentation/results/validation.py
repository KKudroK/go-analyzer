"""Reject cross-session or dangling proof links before publishing a bundle."""


def validate_snapshot(snapshot):
    token=snapshot.get('analysis',{}).get('session_token')
    advanced=snapshot.get('advanced') or {}
    evidence=snapshot.get('evidence',{})
    def sessions(node):
        if isinstance(node,dict):
            if node.get('session_token') is not None and node['session_token']!=token:
                raise ValueError('mixed result sessions')
            for key,value in node.items():
                if key != 'value':sessions(value)  # Decoded target values are payload, not envelope metadata.
        elif isinstance(node,(tuple,list)):
            for value in node:sessions(value)
    sessions(advanced);sessions(evidence)
    sessions(snapshot.get('artifacts',{}));sessions(snapshot.get('relations',{}))
    inter=advanced.get('interprocedural') or {}
    revision=inter.get('revision')
    for row in advanced.get('functions',[]):
        dataflow=row.get('dataflow') or {}
        if revision is not None and dataflow.get('revision') not in (None,revision):
            raise ValueError('mixed dataflow revisions')
    for name in ('go_pseudocode','pseudocode','taint'):
        report=advanced.get(name) or {}
        if revision is not None and report.get('revision') not in (None,revision):
            raise ValueError('mixed result revisions')
        if name=='go_pseudocode':
            for fn in report.get('functions',[]):
                if revision is not None and fn.get('revision') not in (None,revision):
                    raise ValueError('mixed function revisions')
    def reference(value):
        refs=[value] if isinstance(value,str) else value if isinstance(value,(list,tuple)) else []
        for ref in refs:
            if isinstance(ref,str) and ref not in evidence:
                raise ValueError('unresolved evidence reference: '+ref)
    def source_map(node):
        if isinstance(node,dict):
            for key,value in node.items():
                if key=='evidence':reference(value)
                else:source_map(value)
        elif isinstance(node,(list,tuple)):
            for value in node:source_map(value)
    for row in advanced.get('functions',[]):
        for instruction in row.get('ir',{}).get('instructions',[]):reference(instruction.get('evidence'))
    for fn in (advanced.get('go_pseudocode') or {}).get('functions',[]):
        source_map(fn.get('line_map',[]));source_map(fn.get('source_map',{}))
    for fn in (advanced.get('pseudocode') or {}).get('functions',[]):
        for row in fn.get('operations',[])+fn.get('transfers',[]):reference(row.get('evidence'))

    def artifact_links(node):
        if isinstance(node,dict):
            for key,value in node.items():
                if key in ('evidence_id','evidence_ids'):reference(value)
                elif key != 'value':artifact_links(value)
        elif isinstance(node,(list,tuple)):
            for value in node:artifact_links(value)
    artifact_links(snapshot.get('artifacts',{}));artifact_links(snapshot.get('relations',{}))
