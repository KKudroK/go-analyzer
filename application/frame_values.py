"""Export snapshot values separately from static interprocedural facts."""
def frame_value_artifact(observations, *, failure=None):
    if observations is None or observations.get('status') == 'not_requested':
        return dict(status='unavailable', issues=(failure or {}).get('issues') or ['frame_observations_unavailable'], records=dict(frames=[])), []
    frames = observations.get('items', [])
    links = []
    for frame in frames:
        for group in ('values', 'local_candidates', 'machine_values'):
            for value in frame.get(group, ()):
                obj = value.get('object') or {}
                if not obj.get('allocation') or obj['allocation'].get('status') != 'occupied': continue
                links.append(dict(observation_id=value['id'], frame_id=frame['id'], identity=frame['identity'],
                    goroutine_address=frame['g_address'], goid=frame['goid'], frame_index=frame['frame_index'],
                    raw_pc=frame['raw_pc'], storage=value.get('storage'), role=value.get('variable_role',value.get('role')),
                    target_address=value['value'], allocation=obj['allocation'], status=obj['status'],
                    target_views=[v['view_id'] for v in obj.get('target_views', ())],
                    pointer_proven=obj.get('pointer_proven',False), pointer_evidence=value.get('pointer_evidence'),
                    liveness=value.get('liveness'), basis=value.get('basis'), historical_flow=False))
    return dict(status=observations['status'], issues=observations.get('issues', []),
        counts=observations.get('counts', {}), scope='snapshot_frame_values; not_source_variables_or_execution_history',
        upstream_files=['objects.json','goroutines.json','runtime.json'], paths_relative_to='artifact_directory',
        records=dict(frames=frames)), links
