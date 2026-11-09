"""Bind semantic roles only through complete, exact ABI evidence."""
from copy import deepcopy
import re
from shared.analysis import AdvancedLimit


def display_symbol(original,identity):
    stem=re.sub(r'[^A-Za-z0-9_]', '_',original).strip('_') or 'function'
    if stem[0].isdigit():stem='fn_'+stem
    return f'{stem}__m{identity[0]:x}_f{identity[1]}'


def eligible(record,pc=None):
    return (record is not None and record.status in ('associated','assumed') and record.signature is not None
        and record.layout is not None and record.layout.complete and record.abi=='go_internal'
        and (pc is None or record.entry_pc==pc))


def locate(rows,state,values,*,entry,budget):
    """Stack locations are roles, not reads. Never substitute uninitialized spills."""
    out=[]
    for row in rows:
        budget.take('go_nodes');r={k:deepcopy(row[k]) for k in ('index','role','type','size','storage')}
        r['name']='receiver' if row['role']=='receiver' else ('result' if row['role']=='result' else 'arg')+str(row['index'])
        r['components']=[]
        if row['storage']=='registers':
            for part in row['components']:
                budget.take('go_nodes');r['components'].append(dict(deepcopy(part),value=state.get('registers',{}).get(part['register'])))
        else:
            # Function entry/return stack results use the stable callee-entry base.
            # A call-site stack location instead uses the caller's pre-call RSP.
            offset=row['stack_offset']+(8 if entry else 0)
            base=dict(base='entry_sp',offset=offset) if entry else dict(base_value=state.get('registers',{}).get('rsp'),offset=offset)
            r['location']=base;r['value_status']='location_only'
            r['cells']=[]
            if entry and row['role']=='result':
                r['cells']=[deepcopy(c) for c in state.get('cells',[]) if c['base']=='entry_sp' and offset<=c['offset']<offset+row['size']]
        out.append(r)
    return out


def bind_roles(function,df,signatures,call_context,*,budget):
    if (function.identity!=df.identity or function.session_token!=df.session_token or function.revision!=df.revision
        or signatures.session_token!=df.session_token):raise ValueError('Go role input/session/revision mismatch')
    if function.mode=='machine_fallback':return function
    rec=signatures.records.get(function.identity)
    function.signature=dict(status='unavailable' if rec is None else rec.status,complete=False,
        original_symbol=function.name,display_symbol=display_symbol(function.name,function.identity),arguments=[],results=[])
    entries={v['detail']['machine_register']:v['id'] for v in df.values.values() if v['kind']=='entry' and v.get('detail')}
    own=eligible(rec,function.entry_pc)
    model=function.presentation.get('signature')
    modeled=bool(not own and (rec is None or rec.status=='unavailable') and model
                 and model['status']=='modeled' and model['entry_pc']==function.entry_pc)
    try:
        if own:
            args=locate(rec.layout.arguments,dict(registers=entries),df.values,entry=True,budget=budget)
            function.signature.update(complete=True,abi=rec.abi,arguments=args,results=deepcopy(rec.layout.results),evidence=deepcopy(rec.evidence))
            for row in args:function.variables[row['name']]=dict(row,basis=rec.status)
        elif modeled:
            args=locate(model['layout']['arguments'],dict(registers=entries),df.values,entry=True,budget=budget)
            function.signature.update(complete=True,status='modeled',abi='go_internal',arguments=args,
                results=deepcopy(model['layout']['results']),evidence=deepcopy(model['evidence']))
            for row in args:function.variables[row['name']]=dict(row,basis='modeled')
            function.status.coverage=False
            function.status.issues.append('source_prototype_used_for_presentation')
        returns={r['pc']:r for r in df.returns};calls={c['pc']:c for c in df.calls}
        contexts={c['pc']:c for c in call_context if tuple(c.get('identity',()))==df.identity}
        for node in function.nodes:
            pc=node.data.get('pc')
            if node.kind=='return' and pc in returns:
                row=returns[pc];node.data.update(role='go_return' if own or modeled else 'machine_return',return_pc=row['return_address']['value'],
                    caller_sp=row['caller_sp']['value'],raw_outputs=deepcopy(row['raw_register_candidates']),results=[])
                if own:node.data['results']=locate(rec.layout.results,row['state'],df.values,entry=True,budget=budget)
                elif modeled:node.data['results']=locate(model['layout']['results'],row['state'],df.values,entry=True,budget=budget)
            elif node.kind=='call' and pc in calls:
                row=calls[pc];context=contexts.get(pc,{});key=tuple(context.get('summary_identity') or ())
                sig=signatures.records.get(key);node.data.update(signature_status='unavailable',arguments=[],results=[],raw_state=deepcopy(row['incoming_state']),outgoing_state=deepcopy(row.get('outgoing_state',{})))
                if context and context.get('revision')!=df.revision:raise ValueError('stale call context')
                # The summary owner was resolved at an exact entry by the call solver.
                # Interior/indirect targets and same-address observations do not suffice.
                if eligible(sig,row['target'].get('constant')) and row['target'].get('constant')==sig.entry_pc and key:
                    node.data.update(signature_status=sig.status,callee_identity=list(key),signature_evidence=deepcopy(sig.evidence),
                        arguments=locate(sig.layout.arguments,row['incoming_state'],df.values,entry=False,budget=budget),
                        results=locate(sig.layout.results,row.get('outgoing_state',{}),df.values,entry=False,budget=budget))
                target=function.presentation.get('calls',{}).get(pc)
                if target:
                    node.data['callee_symbol']=target['symbol']
                    node.data['call_presentation']=deepcopy(target)
                    # Preserve a conflicting/incomplete actual type binding.
                    actual=signatures.records.get(tuple(target['identity']))
                    if (node.data['signature_status']=='unavailable' and target.get('layout')
                            and (actual is None or actual.status=='unavailable')):
                        node.data.update(signature_status='modeled',callee_identity=target['identity'],
                            signature_evidence=deepcopy(target['evidence']),
                            arguments=locate(target['layout']['arguments'],row['incoming_state'],df.values,entry=False,budget=budget),
                            results=locate(target['layout']['results'],row.get('outgoing_state',{}),df.values,entry=False,budget=budget))
                        function.status.coverage=False
                        if 'source_prototype_used_for_presentation' not in function.status.issues:
                            function.status.issues.append('source_prototype_used_for_presentation')
        if function.presentation:
            from collections import Counter
            counters=Counter()
            for node in function.nodes:
                if node.kind!='call':continue
                for row in node.data.get('results',[]):
                    label=row['type'].get('display_name','')
                    prefix='err' if label=='error' else 'str' if row['type']['kind']=='string' else 'result'
                    for suffix,name in (('.File','file'),('.Cmd','cmd'),('.TCPConn','conn'),('.TCPListener','listener')):
                        if label.endswith(suffix):prefix=name
                    row['name']=prefix+str(counters[prefix]);counters[prefix]+=1
                    row['basis']=node.data['signature_status']
    except AdvancedLimit as exc:return function.fallback(str(exc))
    return function
