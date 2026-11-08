"""Bounded breadth-first selection of uniquely owned direct call targets."""
from .models import ScopeLimitExceeded
from .selection import hard_exclusion,exclusion_unknown


def expand_calls(selection,*,catalog,classifications,request,analyze_batch,scope_budget):
    rows={tuple(r.identity):r for r in classifications};frontier=sorted(selection.selected)
    selection.expansion_complete=True;seen=set();limited=False;pending=set()
    for depth in range(request.callee_depth+1):
        if not frontier:break
        keys=sorted(set(frontier)-seen);seen.update(keys)
        flows,calls=analyze_batch(keys);finished={f.key for f in flows}
        for key in keys:
            if key not in finished:
                selection.unprocessed.append(dict(identity=list(key),reason='code_not_processed'))
                selection.expansion_complete=False
        if any(not f.processing_complete for f in flows):selection.expansion_complete=False
        following=set()
        for call in calls:
            target=(call.callee['module_address'],call.callee['index']) if call.callee else None
            boundary=dict(caller=call.caller,callsite=call.address,target=call.target,
                callee=list(target) if target else None,kind=call.kind,form=call.form,
                target_offset=call.target_offset,boundary_status=call.boundary_status,status=call.status)
            try:scope_budget.take('expansion_calls')
            except ScopeLimitExceeded as exc:
                boundary['reason']=str(exc);selection.boundary_calls.append(boundary)
                selection.issues.append(str(exc));selection.expansion_complete=False;limited=True;break
            if call.kind!='call':reason='non_call_transfer'
            elif call.form!='direct':reason='indirect_target'
            elif call.status=='conflict':reason='conflicting_target'
            elif target not in catalog.entries:reason='unowned_target'
            elif hard_exclusion(rows[target],request):reason='hard_exclusion'
            elif exclusion_unknown(rows[target],request) and request.unknown_policy=='exclude':reason='indeterminate_exclusion'
            elif target in selection.selected:reason='selected'
            elif depth>=request.callee_depth:reason='depth_boundary'
            else:
                try:scope_budget.take('selected_functions')
                except ScopeLimitExceeded as exc:
                    reason=str(exc);selection.expansion_complete=False
                    if target not in pending:
                        selection.unprocessed.append(dict(identity=list(target),reason=reason,via=dict(boundary)))
                        pending.add(target)
                else:
                    row=rows[target];fn=catalog.entries[target].function
                    uncertain=bool(exclusion_unknown(row,request))
                    selection.selected[target]=dict(identity=list(target),name=fn.get('name'),entry_pc=fn.get('entry_pc'),
                        category=row.category,package=row.package,depth=depth+1,inclusion='direct_callee',
                        uncertain=uncertain,via=dict(boundary))
                    if uncertain:selection.uncertain[target]=selection.selected[target]
                    selection.excluded.pop(target,None);following.add(target);reason='expanded'
            boundary['reason']=reason;selection.boundary_calls.append(boundary)
        if limited:
            for key in sorted(following):
                selection.unprocessed.append(dict(identity=list(key),reason='expansion_calls_limit'))
            break
        frontier=sorted(following)
    return selection
