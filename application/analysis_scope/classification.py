"""Conservative function ownership; inlined source contributions stay separate."""
from .models import ClassificationRecord
from .packages import inventory,normalize,prefix_match,package_candidates


def classify_functions(catalog,build_info,*,policy=None,scope_budget=None):
    policy=policy or {};stock=set(inventory()['packages']);rows=[]
    for key,entry in sorted(catalog.entries.items()):
        bi=build_info.for_module(entry.module_address)
        modules=[]
        if bi:
            if bi.get('main'):modules.append(('application',bi['main']))
            modules.extend(('external',d) for d in bi.get('deps',[]))
        known=stock|{m['path'] for _,m in modules}|set(policy.get('application_packages',[]))|{'main'}
        candidates=package_candidates(entry.function.get('name'),known)
        package=candidates[0] if len(candidates)==1 else None
        symbol_package=package
        vendored=bool(package and package not in stock and '/vendor/' in package)
        if vendored:package=package.rsplit('/vendor/',1)[1]
        evidence=[];votes=set();dependency=None
        if vendored:evidence.append(dict(kind='vendor_import',symbol_package=symbol_package,import_path=package))
        def vote(category,kind,**detail):
            votes.add(category);evidence.append(dict(kind=kind,category=category,**detail))
        if package:
            evidence.append(dict(kind='function_name',name=entry.function.get('name'),package=package))
            if package in stock and not vendored:
                category='runtime' if package in ('runtime','runtime/cgo') or prefix_match(package,'internal/runtime') else 'stdlib'
                vote(category,'versioned_inventory',version='go1.26.0')
            if package=='main' and not vendored:vote('application','main_package')
            matches=[(label,m) for label,m in modules if prefix_match(package,m['path'])
                     and (not vendored or label=='external')]
            if matches:
                longest=max(len(m['path']) for _,m in matches)
                for label,m in matches:
                    if len(m['path'])==longest:
                        vote(label,'build_info_module',module=m,blob_address=bi['address']);dependency=m
            for hint in policy.get('application_packages',[]):
                if prefix_match(package,hint):vote('application','user_package',prefix=hint)
        # Only entry source can support a root hint; arbitrary inline files cannot.
        path=entry.entry_source.get('value')
        if path and '/vendor/' not in '/'+normalize(path).lstrip('/'):
            for root in policy.get('application_roots',[]):
                if prefix_match(path,root):vote('application','user_source_root',root=root,path=path)
        conflicts=sorted(votes) if len(votes)>1 else []
        category=next(iter(votes)) if len(votes)==1 else 'unknown'
        issues=[]
        if conflicts:issues.append('conflicting_ownership_evidence')
        if len(candidates)>1:issues.append('ambiguous_package_name')
        if bi is None:issues.append('associated_module_build_info_unavailable')
        rows.append(ClassificationRecord(list(key),category,'supported' if category!='unknown' else 'unknown',
            package,candidates,[dict(p,normalized=normalize(p['path'])) for p in entry.source_paths],
            evidence,conflicts,issues,dependency))
    return rows
