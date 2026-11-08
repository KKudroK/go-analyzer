"""Coordinate root discovery over the session's existing runtime reports."""
from object_linking.object_context.index import AllocationIndex
from object_linking.object_context.roots import recover_roots


def recover_object_roots(session, objects=None):
    def collect():
        modules,module_complete=session.get_modules()
        heap=session.get_heap()
        result=recover_roots(session.memory,modules,session.cached_result('goroutines'),
            AllocationIndex(heap),[] if objects is None else objects.views,
            [] if objects is None else objects.edges,budget=session.runtime_budget,work=session.object_work,
            context_links=[] if objects is None else objects.context_links,
            typed_seeds=[] if objects is None else objects.scope.get('typed_seeds',()))
        result['upstream']=dict(modules=module_complete,heap=heap.complete,objects=objects is not None and objects.complete)
        for name,complete in result['upstream'].items():
            if not complete:
                result['status']='partial';result['issues'].append('upstream_'+name+'_partial')
        return result
    return session.memo('object_roots',collect)
