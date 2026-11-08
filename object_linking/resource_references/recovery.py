"""Reserve typed graph work for resource objects found by ordinary recovery.

This is not a memory scanner: roots must already have a recovered runtime type
and a typed-view or allocation witness. No address or application type is guessed.
The generic graph and its limits remain visible alongside this separate reserve.
"""
from dataclasses import replace
from object_linking.object_context.models import ObjectWork, ObjectLimits, TypedView
from object_linking.object_context.graph import build_graph, finalize_edges


RESOURCE_TYPES = {
    'os.File':'os', 'os.file':'os', 'os.Process':'os', 'exec.Cmd':'os/exec',
    'net.netFD':'net', 'net.TCPConn':'net', 'net.UDPConn':'net', 'net.UnixConn':'net',
    'net.TCPListener':'net', 'net.UnixListener':'net',
    'http.Request':'net/http', 'http.Response':'net/http', 'http.persistConn':'net/http',
    'url.URL':'net/url', 'io.pipe':'io', 'io.PipeReader':'io', 'io.PipeWriter':'io',
}


def _view_rank(view):
    """Prefer valid facts, then the richer captured prefix of a partial value."""
    quality={'valid':0,'partial':1,'unsupported':2,'invalid':3}
    value=view.value if isinstance(view.value,dict) else {}
    captured=sum(f.get('size',len(f.get('hex',''))//2)
                 for read in view.evidence for f in read.get('fragments',()))
    return (quality.get(view.status,4),-len(value.get('entries',())),
            -captured,-len(view.children),view.value is None)


def recover_resource_graph(memory, views, edges, *, seeds, types, allocations, profile, budget):
    work=ObjectWork(ObjectLimits(max_depth=24))
    roots={}
    def select(view):
        typ=types.get(view.type_address)
        if not typ or typ['kind']!='struct':return
        package=RESOURCE_TYPES.get(typ.get('name'))
        actual=typ.get('details',{}).get('package_path')
        if package and (not actual or actual==package):roots.setdefault(view.key,view)
    for record in views:
        if record.status!='invalid':select(record.view)
    for seed in seeds:select(seed)
    report=dict(seed_count=len(roots),seed_views=list(roots),added_views=0,
        scope='reserved_typed_resource_closure; not_a_complete_object_census',
        identity_basis='existing_typed_views_or_allocation_types; package_uncertainty_preserved')
    if not roots:
        report.update(status='not_applicable',usage=work.summary())
        return views,edges,report
    recovered,extra_edges=build_graph(memory,list(roots.values()),types=types,allocations=allocations,
        profile=profile,budget=budget,work=work)
    # Reserved views lead the list so downstream bounded adapters can inspect
    # them. Stable view IDs preserve existing references and allocation witnesses.
    merged={v.id:v for v in recovered}
    refreshed=set(merged)
    report['added_views']=len(refreshed-{v.id for v in views})
    for view in views:
        if view.id not in merged or _view_rank(view)<=_view_rank(merged[view.id]):
            merged[view.id]=view
    # A reserve may itself stop before an already recovered field. Union by the
    # full edge witness instead of deleting all old edges from refreshed roots.
    edge_quality={'resolved':0,'partial':1,'limited':2,'unresolved':3,'pending':4}
    by_edge={}
    for edge in extra_edges+edges:
        key=(edge.source,edge.path,edge.source_address,edge.target_address,edge.target_type,edge.relationship,edge.basis)
        previous=by_edge.get(key)
        if previous is None or edge_quality.get(edge.status,5)<edge_quality.get(previous.status,5):
            by_edge[key]=replace(edge)
    combined=list(by_edge.values())
    for edge in combined:
        if edge.target is None and edge.status=='limited':
            typ=types.get(edge.target_type)
            if typ:
                key=TypedView(edge.target_address,edge.target_type,typ['size'],edge.basis).key
                if key in merged:edge.target=key;edge.status='pending';edge.reason=None
    finalize_edges(merged,combined)
    report.update(status='partial' if work.stops or any(v.status!='valid' for v in recovered)
                  or any(e.status!='resolved' for e in extra_edges) else 'complete',usage=work.summary())
    return list(merged.values()),combined,report
