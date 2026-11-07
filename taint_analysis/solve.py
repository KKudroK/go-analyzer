"""Bounded explicit-flow propagation; absence of a path is never global safety."""
from collections import deque,defaultdict
from code_analysis.models import AdvancedLimit
from .models import TaintReport
from .policy import validate_policy,body_digest,integer
from .bindings import Resolver
from .transfer import Graph,node_key


def check_revision(irs,reports,calls,policy):
    identities={ir.identity for ir in irs}
    if len(identities)!=len(irs) or identities!=set(reports):raise ValueError('IR/dataflow function set mismatch')
    tokens={ir.session_token for ir in irs}|{df.session_token for df in reports.values()}
    revisions={df.revision for df in reports.values()}
    if calls is not None:
        tokens.add(calls.session_token);revisions.add(calls.revision)
        tokens.add(calls.signatures.session_token)
        if set(calls.dataflow_reports)!=set(reports) or any(reports[k] is not calls.dataflow_reports[k] for k in reports):raise ValueError('final call dataflow objects required')
        if any(s.revision!=calls.revision or s.session_token!=calls.session_token for s in calls.summaries.values()):raise ValueError('mixed summary revision/session')
    elif policy.get('scope','interprocedural')!='local':raise ValueError('interprocedural policy requires final call report')
    if len(tokens)>1 or len(revisions)>1:raise ValueError('mixed analysis session/revision')
    return next(iter(tokens),calls.session_token if calls else ''),next(iter(revisions),0)


def analyze_taint(ir_reports,dataflow_reports,calls,policy,*,budget,catalog=None,evidence=None):
    validate_policy(policy);token,revision=check_revision(ir_reports,dataflow_reports,calls,policy)
    result=TaintReport(token,revision,policy);result.findings=[dict(sink=s['id'],pc=None,status='indeterminate',labels=[],witnesses=[],reason='analysis_not_completed') for s in policy['sinks']]
    sources=[];sinks=[];sanitizers=[];graph=None;facts={};witness={};kills=defaultdict(set);return_roots=defaultdict(list)
    labels=sorted({s['label'] for s in policy['sources']});uncertain_source=False;stopped=False;sanitized_owners=set()
    try:
        budget.take('taint_labels',len(labels));graph=Graph(dataflow_reports,budget)
        resolver=Resolver(ir_reports,dataflow_reports,calls,graph,catalog)
        for group,target in (('sources',sources),('sinks',sinks),('sanitizers',sanitizers)):
            for rule in policy.get(group,[]):
                try:
                    if group=='sources' and rule['point']=='store':raise ValueError('store_source_requires_explicit_memory_boundary')
                    bound=resolver.bind(rule)
                    if group=='sources' and rule['point']=='return' and any(b.memory for b in bound):raise ValueError('returned_memory_sources_require_call_after')
                    target.extend(bound);result.bindings.extend(b.to_dict() for b in bound)
                except ValueError as exc:
                    result.unresolved.append(dict(group=group,id=rule['id'],reason=str(exc)))
                    if group=='sources':uncertain_source=True
        # Verify sanitizer identity/body and each condition at the caller's pre-call state.
        for binding in sanitizers:
            rule=binding.rule;ir=resolver.irs.get(binding.signature_identity);reason=None
            if ir is None or body_digest(ir,evidence or {})!=rule['verification']['ir_sha256']:reason='sanitizer_body_not_verified'
            if binding.memory:reason='memory_sanitizer_requires_verified_write_model'
            for condition in rule['conditions']:
                try:
                    condition_rule=dict(rule,point='call_before',location=condition['location'])
                    before=binding.event.get('incoming_state',{})
                    test=resolver.locate(condition_rule,binding.identity,binding.signature_identity,binding.pc,before,binding.event)
                    if len(test.nodes)!=1 or graph.nodes[test.nodes[0]].get('constant')!=integer(condition['equals']):reason='sanitizer_precondition_unproven'
                except ValueError:reason='sanitizer_precondition_unavailable'
            accepted=reason is None
            result.sanitizers.append(dict(id=rule['id'],identity=list(binding.identity),pc=binding.pc,status='applied' if accepted else 'unverified',reason=reason,
                basis='explicit_policy_semantics_with_verified_bytes_and_conditions'))
            if accepted:
                sanitized_owners.add(binding.identity)
                for n in binding.nodes:kills[n].update(rule.get('labels') or labels)
            else:result.unresolved.append(dict(group='sanitizers',id=rule['id'],reason=reason))
        if sanitized_owners and policy.get('scope','interprocedural')!='local':
            from .policy_calls import guard_sanitized_calls
            guard_sanitized_calls(graph,resolver,sanitized_owners,result.boundaries)
        graph.build()
        seeds=[];regions=[]
        for binding in sources:
            label=binding.rule['label']
            if binding.memory:
                root=graph.virtual(binding.identity,binding.pc,'policy_source');seeds.append((root,label,binding.rule['id']))
                regions.append((binding,root))
            elif binding.rule['point']=='return':
                for n in binding.nodes:
                    root=graph.virtual(binding.identity,binding.pc,'policy_source',width=graph.nodes[n]['width'])
                    return_roots[binding.identity,binding.pc,n].append(root);seeds.append((root,label,binding.rule['id']))
            else:
                for n in binding.nodes:seeds.append((n,label,binding.rule['id']))
        if policy.get('scope','interprocedural')=='local':
            for binding,root in regions:graph.memory_source(binding,root)
        else:
            from .regions import connect_regions
            connect_regions(graph,resolver,regions,result.boundaries)
        # A normal modeled return's machine dependencies already exist in callers.
        # Context-matched links additionally carry declared callee sources and sinks.
        if calls is not None and policy.get('scope','interprocedural')!='local':
            for caller,callee,event in resolver.call_events:
                if callee not in dataflow_reports:continue
                callee_df=dataflow_reports[callee];entry=resolver.entry_state(callee);incoming=event.get('incoming_state',{});outgoing=event.get('outgoing_state',{})
                action=(caller,event['pc'],callee)
                uncertain=event.get('summary_status')!='modeled'
                for name,ident in entry.get('registers',{}).items():
                    if name in incoming.get('registers',{}):graph.edge(node_key(caller,incoming['registers'][name]),node_key(callee,ident),uncertain=uncertain,kind='call_argument',action=('enter',action))
                if incoming.get('memory') and entry.get('memory'):graph.edge(node_key(caller,incoming['memory']),node_key(callee,entry['memory']),uncertain=True,kind='call_memory_input',action=('enter',action))
                for ret in callee_df.returns:
                    for name,ident in ret['raw_register_candidates'].items():
                        if name not in outgoing.get('registers',{}):continue
                        source=node_key(callee,ident);target=node_key(caller,outgoing['registers'][name])
                        graph.edge(source,target,uncertain=uncertain,kind='call_result',action=('return',action))
                        for root in return_roots.get((callee,ret['pc'],source),[]):graph.edge(root,target,uncertain=uncertain,kind='declared_return_source',action=('return',action))
        queue=deque()
        def add(node,label,channel,uncertain,context,parent=None,edge=None,source=None,action=None):
            nonlocal stopped
            if label in kills[node]:return
            fact=(label,channel,uncertain,context)
            if fact in facts.setdefault(node,set()):return
            budget.take('taint_facts');budget.take('witness_nodes');facts[node].add(fact)
            row=graph.nodes[node];wid='w'+str(len(result.witness_nodes));witness[node,fact]=wid
            result.witness_nodes.append(dict(id=wid,identity=list(node[:2]),value=node[2],pc=row['pc'],evidence=row.get('evidence'),
                label=label,channel=channel,uncertain=uncertain,parent=parent,edge=edge,source=source,
                call_action=None if action is None else dict(direction=action[0],caller=list(action[1][0]),pc=action[1][1],callee=list(action[1][2]))))
            queue.append((node,fact))
        for node,label,rule in seeds:
            if label in kills[node]:
                # Conflicting source and sanitizer assumptions cannot silently remove a source.
                kills[node].remove(label);result.unresolved.append(dict(group='sanitizers',id=rule,reason='source_sanitizer_conflict'))
            add(node,label,'data',False,(),source=rule)
        while queue:
            node,fact=queue.popleft();label,channel,uncertain,context=fact
            for target,mode,weak,kind,action in graph.edges[node]:
                budget.take('taint_steps');next_context=context;loss=weak
                if action:
                    direction,site=action
                    if direction=='enter':
                        if context is not None and len(context)<budget.limits.max_taint_call_depth:next_context=context+(site,)
                        else:
                            next_context=None;loss=True
                            if 'taint_call_depth_limit' not in result.status.issues:result.status.issues.append('taint_call_depth_limit')
                    elif context:
                        if context[-1]!=site:continue
                        next_context=context[:-1]
                next_channel=channel if mode=='same' else mode
                add(target,label,next_channel,uncertain or loss or not graph.nodes[target]['analysis_valid'],next_context,
                    parent=witness[node,fact],edge=kind,action=action)
        result.status.processing=True;result.status.convergence=True
        result.status.coverage=(not result.unresolved and not result.boundaries and all(df.status.complete for df in dataflow_reports.values()) and (calls is None or calls.converged))
    except AdvancedLimit as exc:
        stopped=True;result.status.issues.append(str(exc));result.status.convergence=False
    if graph is not None:
        for node,items in facts.items():
            if items:result.facts.append(dict(identity=list(node[:2]),value=node[2],facts=[dict(label=l,channel=c,uncertain=u) for l,c,u in sorted({(l,c,u) for l,c,u,_ in items})]))
        result.findings=[]
        for binding in sinks:
            rule=binding.rule;wanted=rule.get('labels') or labels;channel=rule.get('flow','data');hits=[]
            nodes=list(binding.nodes)
            if rule['point']=='return':
                for node in binding.nodes:nodes.extend(return_roots.get((binding.identity,binding.pc,node),[]))
            for node in nodes:
                hits.extend((node,fact) for fact in facts.get(node,()) if fact[0] in wanted and (channel=='any' or fact[1]==channel))
            precise=any(not fact[2] for _,fact in hits)
            uncertain=(stopped or uncertain_source or any(not df.status.convergence for df in dataflow_reports.values()) or bool(result.boundaries))
            if not hits and not uncertain:
                try:uncertain=graph.unknown_ancestor(nodes,stops={n for n,removed in kills.items() if set(wanted)<=removed})
                except AdvancedLimit as exc:uncertain=True;result.status.processing=False;result.status.issues.append(str(exc))
            outcome='tainted_possible' if precise and not stopped else 'indeterminate' if hits or uncertain else 'no_explicit_flow_found'
            result.findings.append(dict(sink=rule['id'],identity=list(binding.identity),pc=binding.pc,point=rule['point'],location=rule['location'],
                status=outcome,flow=channel,labels=sorted({fact[0] for _,fact in hits}),witnesses=sorted({witness[n,fact] for n,fact in hits}),
                interpretation='possible_explicit_dependency; not_a_feasible_execution_trace'))
        for rule in policy['sinks']:
            if not any(f['sink']==rule['id'] for f in result.findings):result.findings.append(dict(sink=rule['id'],pc=None,status='indeterminate',labels=[],witnesses=[],reason='sink_not_resolved'))
        for key,df in dataflow_reports.items():result.boundaries.extend(dict(identity=list(key),**b) for b in df.boundaries)
    return result
