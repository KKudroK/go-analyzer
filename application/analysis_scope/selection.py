"""Explicit AND/OR filter semantics with unknown evidence preserved."""
from .models import ScopeSelection,ScopeLimitExceeded
from .packages import prefix_match


def hard_exclusion(row,request):
    reasons=[]
    if row.category in request.exclude_categories:reasons.append('category')
    if row.package and any(prefix_match(row.package,p) for p in request.exclude_package_prefixes):reasons.append('package')
    return reasons


def exclusion_unknown(row,request):
    reasons=[]
    if request.exclude_categories and row.category=='unknown' and 'unknown' not in request.exclude_categories:
        reasons.append('category')
    if request.exclude_package_prefixes and row.package is None:reasons.append('package')
    return reasons


def observed_keys(catalog,goroutines,request):
    rows={};seen_goids=set();issues=[]
    if goroutines:
        for g in goroutines.goroutines:
            if g.goid is not None:seen_goids.add(g.goid)
            if request.goids and g.goid not in request.goids:continue
            if not g.active or not g.context or g.context.status!='valid':continue
            for f in g.frames:
                fn=f.function or {};key=(fn.get('module_address'),fn.get('index'))
                if key not in catalog.entries or key in catalog.ambiguous:
                    issues.append(dict(goid=g.goid,frame_index=f.index,reason='unowned_or_ambiguous_frame'));continue
                rows.setdefault(key,[]).append(dict(goid=g.goid,g_address=g.address,frame_index=f.index,
                    raw_pc=f.raw_pc,symbol_pc=f.symbol_pc,pc_kind=f.pc_kind))
    return rows,dict(source_complete=bool(goroutines and goroutines.complete),issues=issues,
                     source_issues=list(goroutines.issues) if goroutines else ['goroutines_unavailable'],
                     unmatched_goids=sorted(set(request.goids)-seen_goids))


def select_seeds(catalog,classifications,request,*,goroutines=None,scope_budget):
    result=ScopeSelection();classified={tuple(r.identity):r for r in classifications}
    observed={}
    if request.observed_frames:
        observed,result.observed=observed_keys(catalog,goroutines,request)
        result.unmatched.extend(dict(kind='goid',value=g) for g in result.observed['unmatched_goids'])
    matches={k:set() for k in ('name','address','category','package','source')}
    for key,entry in sorted(catalog.entries.items()):
        row=classified[key];fn=entry.function;predicates={};source_matches=[]
        for n in request.function_names:
            if fn.get('name')==n:matches['name'].add(n)
        for a in request.function_addresses:
            if fn.get('entry_pc')==a:matches['address'].add(a)
        if request.function_names or request.function_addresses:
            predicates['identity']=fn.get('name') in request.function_names or fn.get('entry_pc') in request.function_addresses
        if request.categories:
            if row.category in request.categories:
                predicates['category']=True;matches['category'].add(row.category)
            else:predicates['category']=None if row.category=='unknown' else False
        if request.package_prefixes:
            matched=[p for p in request.package_prefixes if row.package and prefix_match(row.package,p)]
            matches['package'].update(matched);predicates['package']=bool(matched) if row.package else None
        if request.source_prefixes:
            for p in request.source_prefixes:
                found=[s for s in row.source_paths if prefix_match(s['path'],p)]
                if found:matches['source'].add(p);source_matches.extend(found)
            predicates['source']=True if source_matches else False if entry.source_complete and row.source_paths else None
        if request.observed_frames:predicates['observed_frame']=key in observed
        if exclusion_unknown(row,request):predicates['hard_exclusion_evidence']=None
        evidence=dict(identity=list(key),name=fn.get('name'),entry_pc=fn.get('entry_pc'),category=row.category,
                      package=row.package,predicates=predicates,matched_sources=source_matches,
                      observed_frames=observed.get(key,[]))
        definite=all(v is not False for v in predicates.values())
        uncertain=any(v is None for v in predicates.values())
        excluded=hard_exclusion(row,request)
        if excluded:
            result.excluded[key]=dict(evidence,reason='hard_exclusion',excluded_by=excluded,inclusion_conflict=definite)
        elif not definite:
            result.excluded[key]=dict(evidence,reason='predicate_mismatch')
        elif uncertain and request.unknown_policy=='exclude':
            result.excluded[key]=dict(evidence,reason='unknown_policy_exclude')
        else:
            try:scope_budget.take('selected_functions')
            except ScopeLimitExceeded as exc:
                result.unprocessed.append(dict(evidence,reason=str(exc)));continue
            result.selected[key]=dict(evidence,depth=0,inclusion='seed',uncertain=uncertain)
            if uncertain:result.uncertain[key]=result.selected[key]
    for kind,values in [('name',request.function_names),('address',request.function_addresses),
                        ('category',request.categories),('package',request.package_prefixes),('source',request.source_prefixes)]:
        result.unmatched.extend(dict(kind=kind,value=v) for v in values if v not in matches[kind])
    return result
