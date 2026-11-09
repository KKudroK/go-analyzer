"""Use ownership and observed frame identities only to allocate work, never facts."""
def _priorities(keys, scope, goroutines):
    classes={tuple(r.identity):r.category for r in scope.classifications} if scope else {}
    observed=set()
    if goroutines:
        for g in goroutines.goroutines:
            for frame in g.frames:
                fn=frame.function or {}
                if frame.status=='valid':observed.add((fn.get('module_address'),fn.get('index')))
    groups={k:'application' if classes.get(k)=='application' else 'observed' if k in observed else 'background' for k in keys}
    order=sorted(groups,key=lambda k:({'application':0,'observed':1,'background':2}[groups[k]],k not in observed,k))
    return order,groups


def code_function_order(session, keys):
    # CFG must not start optional heap or goroutine recovery to get priorities.
    return _priorities(keys,session.cached_result('scope'),session.cached_result('goroutines'))[0]


def schedule_functions(session,functions):
    def prepare():
        order,groups=_priorities((f.key for f in functions),session.get_scope(),session.cached_result('goroutines'))
        session.advanced_budget.configure_allocations(groups)
        return order
    order=session.memo('advanced_schedule',prepare)
    bykey={f.key:f for f in functions}
    if set(order)!=set(bykey):raise ValueError('advanced schedule function set changed')
    return [bykey[k] for k in order]
