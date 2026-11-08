"""Finite typed views; edges preserve aliases and never strengthen their roots."""
from collections import deque
from .models import TypedView, ReferenceEdge, ObjectLimit
from .values import decode_value


def build_graph(memory, seeds, *, types, allocations, profile, budget, work):
    queue = deque()
    queued, records, edges = set(), {}, []
    def enqueue(view, depth):
        if view.key in queued:
            return
        if depth > work.limits.max_depth:
            if 'depth_limit' not in work.stops:
                work.stops.append('depth_limit')
            raise ObjectLimit('depth_limit')
        work.take('views')
        queued.add(view.key)
        queue.append((view, depth))
    for seed in seeds:
        try:
            enqueue(seed, 0)
        except ObjectLimit:
            break
    while queue:
        view, depth = queue.popleft()
        record = decode_value(memory, view, types=types, allocations=allocations,
                              profile=profile, budget=budget, work=work)
        records[view.key] = record
        for c in record.children:
            try:
                work.take('edges')
            except ObjectLimit as exc:
                record.issue(str(exc))
                break
            edge = ReferenceEdge(record.id, c['path'], c['source_address'], c['address'],
                                 c['type_address'], c['relationship'], c['basis'])
            edges.append(edge)
            if c['type_address'] is None:
                edge.status, edge.reason = 'unresolved', 'target_type_unknown'
                continue
            target = TypedView(c['address'], c['type_address'], c['extent'], c['basis'])
            try:
                enqueue(target, depth+1)
                edge.target = target.key
            except ObjectLimit as exc:
                edge.status, edge.reason = 'limited', str(exc)
                record.issue(str(exc))
    finalize_edges(records,edges)
    return list(records.values()), edges


def finalize_edges(records, edges):
    """Resolve against the final view set, including independently found aliases."""
    from .maps import link_map_values
    incomplete = link_map_values(records, edges)
    for edge in edges:
        if edge.target:
            target = records.get(edge.target)
            descendants_partial = edge.relationship in ('map_key', 'map_element') and edge.target in incomplete
            edge.status = 'resolved' if target and target.status == 'valid' and not descendants_partial else 'partial'
            edge.reason = None
            if edge.status == 'partial':
                edge.reason = ('target_descendants_partial' if target and target.status == 'valid' and descendants_partial
                               else 'target_value_' + (target.status if target else 'unavailable'))
