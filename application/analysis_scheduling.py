"""Use ownership and observed frame identities only to allocate work, never facts."""
def schedule_functions(session,functions):
    def prepare():
        classes={tuple(r.identity):r.category for r in session.get_scope().classifications}
        observed=set();gs=session.cached_result('goroutines')
        if gs:
            for g in gs.goroutines:
                for frame in g.frames:
                    fn=frame.function or {}
                    if frame.status=='valid':observed.add((fn.get('module_address'),fn.get('index')))
        groups={f.key:'application' if classes.get(f.key)=='application' else 'observed' if f.key in observed else 'background' for f in functions}
        order=sorted(groups,key=lambda k:({'application':0,'observed':1,'background':2}[groups[k]],k not in observed,k))
        session.advanced_budget.configure_allocations(groups)
        return order
    order=session.memo('advanced_schedule',prepare)
    bykey={f.key:f for f in functions}
    if set(order)!=set(bykey):raise ValueError('advanced schedule function set changed')
    return [bykey[k] for k in order]
