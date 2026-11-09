"""Default all-function orchestration over one read-only PodDump input.

CFG completes before optional state discovery; advanced work then uses cached
frames for priorities. Missing state never suppresses functions or machine code.
"""
from dataclasses import asdict, replace
from pathlib import Path
from datetime import datetime, timezone
import hashlib
from memory_input import ProcessMemory
from shared.runtime_state import load_profile, BudgetExceeded, RuntimeLimits
from shared.analysis import AdvancedLimit
from reconstruction.code_recovery.disassemble import DecoderUnavailable
from reconstruction.control_flow.models import GraphLimitExceeded, GraphLimits
from .session import AnalysisSession, AnalysisSettings
from .analysis_scope.models import ScopeRequest, ScopeLimitExceeded
from .control_flow_recovery import recover_control_flow
from .code_analysis import analyze_code
from reconstruction.control_flow.observations import attach_contexts
from object_linking.object_context import recover_object_context
from .artifacts import envelope, mappings, thread_registers, typed_strings, collect_read_evidence
from presentation.results import write_bundle

EXPECTED_FAILURES=(ValueError,OSError,BudgetExceeded,AdvancedLimit,GraphLimitExceeded,ScopeLimitExceeded,DecoderUnavailable)


def build_snapshot(memory, profile, *, settings=None):
    settings=settings or AnalysisSettings(pseudocode_style='go')
    settings=replace(settings, observe_cached_runtime=True, allocate_advanced_budget=True,
        meter_graph_counts=settings.graph_limits==GraphLimits() and settings.meter_graph_counts is not False,
        meter_runtime_io=settings.runtime_limits==RuntimeLimits(),
        reserve_resource_objects=settings.object_limits is None)
    if settings.scope_request != ScopeRequest() or settings.with_objects or settings.with_goroutines:
        raise ValueError('default pipeline requires all-function scope and separate observation stages')
    if settings.pseudocode_style!='go':raise ValueError('default pipeline requires Go-like presentation')
    session=AnalysisSession(memory,profile=profile,settings=settings)
    stages={}; artifacts={}; objects=None
    def attempt(name, action):
        try:
            value=action()
        except EXPECTED_FAILURES as exc:
            stages[name]=dict(status='unavailable',issues=[dict(error=type(exc).__name__,message=str(exc))])
            return None
        complete=getattr(value,'complete',True)
        stages[name]=dict(status='complete' if complete else 'partial',issues=list(getattr(value,'issues',[])))
        return value
    catalog=attempt('metadata',session.get_catalog)
    scope=attempt('classification',session.get_scope) if catalog is not None else None
    classes={tuple(r.identity):r.to_dict() for r in scope.classifications} if scope else {}
    entries=[]
    if catalog:
        for key,entry in catalog.entries.items():
            entries.append(dict(identity=list(key),function=entry.function,source_paths=entry.source_paths,
                entry_source=entry.entry_source,classification=classes.get(key,dict(identity=list(key),category='unknown',
                    confidence='unknown',issues=['classification_unavailable'],evidence=[]))))
    # Persist flow separately; advanced failures must never discard decoded bytes.
    flow=attempt('code',lambda:recover_control_flow(memory,profile=profile,session=session)) if catalog else None
    advanced=None
    types=attempt('types',session.get_types) if catalog else None
    if types is not None:
        stages['types']['status']='complete' if types and all(t.complete for t in types) else 'partial'
    artifacts['runtime']=dict(status='complete' if catalog and catalog.complete and stages.get('types',{}).get('status')=='complete' else 'partial',
        issues=list(catalog.issues) if catalog else ['metadata_unavailable'],records=dict(
            modules=[m.to_dict() for m in catalog.modules] if catalog else [],
            types=[r.to_dict() for r in types] if types is not None else [],
            pc_metadata=[r.to_dict() for r in catalog.pc_reports.values()] if catalog else [],
            build_info=scope.build_info.to_dict() if scope else None))
    # Optional state attempts cannot suppress CFG or later IR. Cached runtime
    # evidence is supplied to the later solver to retain the exact observed PCs.
    gs=attempt('goroutines',session.get_goroutines)
    hp=attempt('heap',session.get_heap)
    objects=attempt('objects',lambda:recover_object_context(memory,profile=profile,session=session)) if gs is not None and hp is not None else None
    for name,value in [('goroutines',gs),('heap',hp),('objects',objects)]:
        artifacts[name]=envelope(value) if value is not None else dict(status='unavailable',
            issues=stages.get(name,{}).get('issues',['upstream_unavailable']),records={})
    if objects is not None:
        artifacts['objects']['records'].pop('upstream',None)
        artifacts['objects']['upstream_files']=['runtime.json','heap.json','goroutines.json']
        artifacts['objects']['paths_relative_to']='artifact_directory'
    from .object_roots import recover_object_roots
    roots=attempt('object_roots',lambda:recover_object_roots(session,objects)) if hp is not None else None
    artifacts['object_roots']=dict(status=roots['status'],issues=roots['issues'],records=roots,
        upstream_files=['objects.json','runtime.json','registers.json'],paths_relative_to='artifact_directory') if roots else dict(
        status='unavailable',issues=stages.get('object_roots',{}).get('issues',['heap_unavailable']),records={})
    stages['object_roots']=dict(status=artifacts['object_roots']['status'],issues=artifacts['object_roots']['issues'])
    artifacts['strings']=typed_strings(artifacts['objects'])
    artifacts['mappings']=mappings(memory)
    artifacts['registers']=thread_registers(memory)
    from .resource_references import recover_resources
    artifacts.update(recover_resources(artifacts))
    for name in ('files','sockets','processes','ipc'):
        stages[name]=dict(status=artifacts[name]['status'],issues=artifacts[name]['issues'])
    from .resource_references import recover_network
    artifacts['network']=recover_network(artifacts)
    stages['network']=dict(status=artifacts['network']['status'],issues=artifacts['network']['issues'])
    for name in ('sensitive','kernel','kubernetes'):
        artifacts[name]=dict(status='not_implemented',issues=['semantic_extractor_not_implemented'],records=[])
    artifacts['sensitive']=dict(status='deferred',issues=['A74_identification_criteria_pending'],records=[])
    if flow is not None:
        advanced=attempt('ir',lambda:analyze_code(memory,profile=profile,session=session,stage='ir'))
        calls=attempt('calls',lambda:analyze_code(memory,profile=profile,session=session,stage='calls'))
        if calls is not None:advanced=calls
        result=attempt('reconstruction',lambda:analyze_code(memory,profile=profile,session=session,stage='pseudocode'))
        if result is not None:advanced=result
    if gs is not None and flow is not None:
        pc_observations=attempt('frame_observations',lambda:attach_contexts(flow.functions,gs,budget=session.graph_budget))
        if pc_observations is not None:
            flow.observations=pc_observations
            flow.goroutines=dict(complete=gs.complete,counts=dict(goroutines=len(gs.goroutines)))
            flow.completion['observations']='complete' if gs.complete and all(x.status in ('matched','decoded_not_entry_reached','not_selected') for x in pc_observations) else 'partial'
            stages['frame_observations']['status']=flow.completion['observations']
        if advanced is not None and advanced.interprocedural is not None:
            observation=advanced.interprocedural.observations
            if observation is not None:
                stages['call_observations']=dict(status=observation['status'],issues=observation.get('issues',[]))
            advanced.source['observations']=[o.to_dict() for o in flow.observations]
            advanced.source['goroutines']=flow.goroutines
            advanced.source['completion']['observations']=flow.completion.get('observations','partial')
        else:stages['call_observations']=dict(status='unavailable',issues=['interprocedural_unavailable'])
    else:stages['call_observations']=dict(status='unavailable',issues=['goroutines_or_code_unavailable'])
    from .frame_values import frame_value_artifact
    observation = None if advanced is None or advanced.interprocedural is None else advanced.interprocedural.observations
    if (observation is None or observation.get('status') == 'not_requested') and gs is not None and catalog is not None:
        from .call_observations import attach_call_observations
        observation = attempt('frame_values', lambda:attach_call_observations(session, [], flow, None,
            goroutines=gs, objects=objects))
    artifacts['frame_values'], value_links = frame_value_artifact(observation, failure=stages.get('frame_values'))
    stages['frame_values'] = dict(status=artifacts['frame_values']['status'], issues=artifacts['frame_values']['issues'])
    from reconstruction.control_flow.indirect import recover_indirect_calls
    indirect=attempt('indirect_calls',lambda:recover_indirect_calls(memory,flow,catalog.function_reports,
        interprocedural=None if advanced is None else advanced.interprocedural,goroutines=gs,
        views=[] if objects is None else objects.views,budget=session.runtime_budget)) if flow is not None and catalog else None
    artifacts['indirect_calls']=dict(status=indirect['status'],issues=indirect['issues'],records=indirect) if indirect else dict(
        status='unavailable',issues=stages.get('indirect_calls',{}).get('issues',['code_unavailable']),records={})
    stages['indirect_calls']=dict(status=artifacts['indirect_calls']['status'],issues=artifacts['indirect_calls']['issues'])
    flow_dict=flow.to_dict() if flow is not None else None
    advanced_dict=advanced.to_dict() if advanced is not None else None
    from .resource_references import recover_commands
    artifacts['commands']=recover_commands(artifacts,flow_dict)
    stages['commands']=dict(status=artifacts['commands']['status'],issues=artifacts['commands']['issues'])
    evidence=dict(session.evidence.records)
    collect_read_evidence(artifacts,evidence,session.token)
    from presentation.results.files import function_id
    frame_links=[]
    if gs:
        for g in gs.goroutines:
            for frame in g.frames:
                fn=frame.function or {};key=(fn.get('module_address'),fn.get('index'))
                if catalog and key in catalog.entries:
                    frame_links.append(dict(goroutine_address=g.address,goid=g.goid,frame_index=frame.index,
                        function_id=function_id(key),raw_pc=frame.raw_pc,symbol_pc=frame.symbol_pc,
                        basis='recovered_frame_pc',status=frame.status))
    relations=dict(scope='snapshot_relations; not_execution_history',frame_functions=frame_links,
        frame_value_objects=value_links,
        object_roots=[] if roots is None else roots['roots'],
        indirect_calls=[] if indirect is None else indirect['records'],
        object_edges=[x.to_dict() for x in objects.edges] if objects else [],
        context_links=[x.to_dict() for x in objects.context_links] if objects else [],
        call_observations=[] if advanced is None or advanced.interprocedural is None else advanced.interprocedural.observations)
    from object_linking.reference_graph import build_reference_graph
    reference_graph=build_reference_graph(objects,roots,value_links,frame_status=artifacts['frame_values']['status'])
    artifacts['reference_graph']=dict(status=reference_graph['status'],issues=reference_graph['issues'],records=reference_graph)
    stages['reference_graph']=dict(status=reference_graph['status'],issues=reference_graph['issues'])
    from object_linking.resource_references.contexts import link_contexts
    resource_contexts=link_contexts(reference_graph,{k:artifacts[k] for k in ('files','sockets','processes','ipc')},frame_links)
    artifacts['resource_contexts']=resource_contexts
    stages['resource_contexts']=dict(status=resource_contexts['status'],issues=resource_contexts['issues'])
    relations['resource_contexts']=resource_contexts['records']
    from object_linking.resource_references.artifact_contexts import link_artifacts
    artifact_contexts=link_artifacts(reference_graph,{k:artifacts[k] for k in ('commands','network')},frame_links)
    for row in artifact_contexts['records']:
        key=row.get('function_identity')
        if key and catalog and tuple(key) in catalog.entries:row['function_id']=function_id(key)
        elif row.get('function'):row['function_id']=row['function'].get('function_id')
    artifacts['artifact_contexts']=artifact_contexts
    stages['artifact_contexts']=dict(status=artifact_contexts['status'],issues=artifact_contexts['issues'])
    relations['artifact_contexts']=artifact_contexts['records']
    complete=bool(entries) and all(v['status']=='complete' for v in stages.values())
    return dict(schema_version=1,analysis=dict(session_token=session.token,profile=profile.id,
        process=dict(pid=memory.pid,starttime=memory.starttime,architecture=memory.architecture,capture_complete=memory.capture_complete),
        scope='all_discovered_functions',settings=asdict(settings),created_at=datetime.now(timezone.utc).isoformat(),
        source_reconstruction=False,snapshot_is_execution_history=False),
        summary=dict(complete=complete,stages=stages,issues=[],usage=dict(runtime=session.runtime_budget.summary(),advanced=session.advanced_budget.summary(),graph=session.graph_budget.summary()),
            extensions=dict(network=artifacts['network']['status'],sensitive='deferred',kernel='not_implemented',kubernetes='not_implemented'),taint='not_requested_without_policy'),
        catalog=entries,flow=flow_dict,advanced=advanced_dict,artifacts=artifacts,relations=relations,evidence=evidence)


def analyze_dump(core, manifest, *, profile='go1.26.0-linux-amd64', output_root='result'):
    layout=load_profile(profile) if isinstance(profile,str) else profile
    core=Path(core).resolve();manifest=Path(manifest).resolve()
    with ProcessMemory.open(core,manifest) as memory:
        snapshot=build_snapshot(memory,layout)
        stat=core.stat()
        snapshot['analysis']['inputs']=dict(core=dict(path=str(core),size=stat.st_size,mtime_ns=stat.st_mtime_ns,
            sha256=None,hash_status='not_computed'),manifest=dict(path=str(manifest),sha256=hashlib.sha256(manifest.read_bytes()).hexdigest()))
        return write_bundle(snapshot,output_root)
