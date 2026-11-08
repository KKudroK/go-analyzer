"""Shared, opt-in selection arguments for preview and control-flow consumers."""
from .models import ScopeRequest,ScopeLimits,CATEGORIES

_FIELDS={'category':'categories','package_prefix':'package_prefixes','source_prefix':'source_prefixes',
         'exclude_category':'exclude_categories','exclude_package_prefix':'exclude_package_prefixes',
         'application_root':'application_roots','application_package':'application_packages','goid':'goids'}


def add_scope_arguments(parser,*,control=False):
    if control:parser.add_argument('--classify',action='store_true')
    for name in _FIELDS:
        kw=dict(action='append')
        if name in ('category','exclude_category'):kw['choices']=CATEGORIES
        if name=='goid':kw['type']=lambda v:int(v,0)
        parser.add_argument('--'+name.replace('_','-'),**kw)
    parser.add_argument('--observed-frames',action='store_true')
    parser.add_argument('--unknown-policy',choices=('keep','exclude'))
    parser.add_argument('--callee-depth',type=int)
    for name in vars(ScopeLimits()):parser.add_argument('--'+name.replace('_','-'),type=lambda v:int(v,0))


def scope_options(args,*,control=False):
    enabled=(not control or args.classify or args.observed_frames or args.unknown_policy is not None
             or args.callee_depth is not None or any(getattr(args,n) is not None for n in _FIELDS)
             or any(getattr(args,n) is not None for n in vars(ScopeLimits())))
    if not enabled:return {}
    request=ScopeRequest(**{dst:tuple(getattr(args,src) or ()) for src,dst in _FIELDS.items()},
        observed_frames=args.observed_frames,unknown_policy=args.unknown_policy or 'keep',
        callee_depth=args.callee_depth if args.callee_depth is not None else 0)
    limits=ScopeLimits(**{n:getattr(args,n) for n in vars(ScopeLimits()) if getattr(args,n) is not None})
    return dict(scope_request=request,scope_limits=limits)
