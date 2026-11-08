"""Associate snapshot words with independently recovered allocations and views.

Target evidence never supplies a source variable type or proves that an arbitrary
machine word is a pointer. No memory reads or graph expansion happen here.
"""
from bisect import bisect_right
from itertools import accumulate
from shared.analysis import AdvancedLimit


class ObjectObservationIndex:
    def __init__(self, lookup, views=(), edges=(), *, budget=None):
        self.lookup, self.budget = lookup, budget
        self.views = sorted((v for v in views if v.status in ('valid', 'partial', 'unsupported')),
                            key=lambda v: (v.view.address, v.id))
        self.starts = [v.view.address for v in self.views]
        self.ends = list(accumulate((max(0, v.view.address + max(v.view.extent, 1))
                                     for v in self.views), max))
        self.paths = {}
        for edge in edges:
            if edge.target and edge.relationship in ('field', 'element'):
                self.paths.setdefault(edge.target, []).append(dict(parent_view=edge.source,
                    path=edge.path, relationship=edge.relationship, status=edge.status, basis=edge.basis))

    def resolve(self, value, *, pointer=True, target_type=None, budget=None):
        if type(value) is not int or not 0 <= value < 1 << 64:
            return dict(status='invalid', reason='address_outside_64_bits')
        if value == 0:
            return dict(status='nil' if pointer else 'zero', pointer_proven=pointer)
        allocation = self.lookup(value)
        if allocation.get('status') != 'occupied':
            return dict(status='unavailable', address=value, allocation=allocation, pointer_proven=pointer)
        result = dict(status='address_only', address=value, allocation=allocation,
            target_type=target_type, views=[], target_views=[], issues=[], pointer_proven=pointer,
            source_type_status='signature' if pointer and target_type else 'unknown',
            basis='current_snapshot_address_and_independent_typed_view', historical_flow=False)
        work = budget or self.budget
        exact = []
        i = bisect_right(self.starts, value) - 1
        try:
            while i >= 0 and self.ends[i] > value:
                if work: work.take('call_observations')
                v = self.views[i]
                if value < v.view.address + max(v.view.extent, 1):
                    paths = []
                    for path in self.paths.get(v.id, ()):
                        if work: work.take('call_observations')
                        paths.append(dict(path))
                    result['target_views'].append(dict(view_id=v.id, address=v.view.address,
                        offset=value-v.view.address, extent=v.view.extent, type_address=v.view.type_address,
                        type_name=v.type_name, kind=v.kind, status=v.status, type_basis=v.view.type_basis,
                        value=v.value if isinstance(v.value, (bool, int, float, str)) else None,
                        value_reference=v.id, paths=paths, issues=list(v.issues)))
                    if pointer and target_type and v.view.type_address == target_type and v.view.address == value:
                        exact.append(v)
                i -= 1
        except AdvancedLimit as exc:
            result.update(status='partial');result['issues'].append(str(exc))
            return result
        result['views'] = [v.id for v in exact]
        if len(exact) == 1:
            result['status'] = 'typed_view_match' if exact[0].status == 'valid' else 'typed_view_partial'
        elif len(exact) > 1:
            result.update(status='ambiguous');result['issues'].append('multiple_typed_targets')
        return result
