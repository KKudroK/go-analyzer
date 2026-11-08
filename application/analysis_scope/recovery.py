"""Prepare metadata and optional observed roots without loading a decoder."""
from shared.runtime_state import RuntimeBudget,load_profile
from .models import ScopeRequest,ScopeBudget,ScopeReport
from .catalog import recover_catalog
from .buildinfo import recover_build_info
from .classification import classify_functions
from .selection import select_seeds


def _prepare_scope(memory,module_addresses=None,*,profile,request=None,runtime_budget=None,
                  metadata_limits=None,scope_budget=None,with_goroutines=False,allgs_address=None,session=None):
    if profile.id!='go1.26.0-linux-amd64':raise ValueError('unsupported scope profile')
    request=request or ScopeRequest();runtime_budget=runtime_budget or RuntimeBudget();scope_budget=scope_budget or ScopeBudget()
    if allgs_address is not None:
        if type(allgs_address) is not int or not 0<=allgs_address<1<<64:raise ValueError('invalid allgs address')
        if not (with_goroutines or request.observed_frames):raise ValueError('allgs address requires Goroutine analysis')
    catalog=session.get_catalog() if session else recover_catalog(memory,module_addresses,profile=profile,runtime_budget=runtime_budget,metadata_limits=metadata_limits)
    bi=session.get_build_info() if session else recover_build_info(memory,image_evidence=catalog.image_evidence,runtime_budget=runtime_budget,scope_budget=scope_budget)
    rows=classify_functions(catalog,bi,policy=dict(application_packages=request.application_packages,
        application_roots=request.application_roots),scope_budget=scope_budget)
    gs=None
    if (with_goroutines or request.observed_frames) and not bi.version_conflicts:
        from runtime_recovery.goroutine_recovery import recover_goroutines
        gs=session.get_goroutines() if session else recover_goroutines(memory,[m.address for m in catalog.modules if m.status!='invalid'],profile=profile,
                             allgs_address=allgs_address,unwind=True,budget=runtime_budget)
    selection=select_seeds(catalog,rows,request,goroutines=gs,scope_budget=scope_budget)
    if bi.version_conflicts:selection.issues.append('associated_go_version_conflict')
    return ScopeReport(profile.id,catalog,bi,rows,selection,request,
                       dict(runtime=runtime_budget.summary(),scope=scope_budget.summary()),gs)


def prepare_scope(memory,module_addresses=None,*,profile,request=None,runtime_budget=None,
                  metadata_limits=None,scope_budget=None,with_goroutines=None,allgs_address=None,session=None):
    if session is not None:
        session.require_same_input(memory,profile)
        session.require_options(module_addresses=module_addresses,scope_request=request,metadata_limits=metadata_limits,
                                with_goroutines=with_goroutines,allgs_address=allgs_address)
        if runtime_budget is not None and runtime_budget is not session.runtime_budget:raise ValueError('session runtime budget mismatch')
        if scope_budget is not None and scope_budget is not session.scope_budget:raise ValueError('session scope budget mismatch')
        st=session.settings
        return session.memo('scope',lambda:_prepare_scope(memory,st.module_addresses,profile=profile,request=st.scope_request,
            runtime_budget=session.runtime_budget,scope_budget=session.scope_budget,metadata_limits=st.metadata_limits,
            with_goroutines=st.with_goroutines,allgs_address=st.allgs_address,session=session))
    return _prepare_scope(memory,module_addresses,profile=profile,request=request,runtime_budget=runtime_budget,
        metadata_limits=metadata_limits,scope_budget=scope_budget,with_goroutines=bool(with_goroutines),allgs_address=allgs_address)
