"""IR and local dependencies over one cached core/manifest analysis session."""
from dataclasses import replace
from runtime_state.analysis_session import AnalysisSession,AnalysisSettings
from control_flow import recover_control_flow
from instruction_ir import lift_function
from data_flow import analyze_function
from .models import AdvancedReport

def analyze_code(memory,*,profile,stage='dataflow',scope_request=None,module_addresses=None,
                 limits=None,settings=None,session=None):
    if stage not in ('ir','dataflow'):raise ValueError('phase 1 supports ir or dataflow stages')
    options=dict(scope_request=scope_request,module_addresses=module_addresses,advanced_limits=limits)
    if session is None:
        configured=settings or AnalysisSettings()
        configured=replace(configured,**{k:v for k,v in options.items() if v is not None})
        session=AnalysisSession(memory,profile=profile,settings=configured)
    else:
        session.require_same_input(memory,profile);session.require_options(**options)
        if settings is not None and settings!=session.settings:raise ValueError('analysis session settings mismatch')
    def recover():
        flow=recover_control_flow(memory,profile=profile,session=session)
        lifted=session.memo('instruction_ir',lambda:[lift_function(f,evidence=session.evidence,budget=session.advanced_budget)
                                                    for f in flow.functions])
        # Phase 1 does not guess a callee's convention from its name or entry address.
        data=session.memo('data_flow',lambda:[analyze_function(ir,budget=session.advanced_budget) for ir in lifted]) if stage=='dataflow' else [None]*len(lifted)
        source=flow.to_dict()
        source={k:source[k] for k in ('completion','discovery','sources','analysis_scope','calls','observations',
                                      'goroutines','unmatched_selectors','unprocessed_functions','issues')}
        usage=dict(flow.usage,advanced=session.advanced_budget.summary())
        return AdvancedReport(session.token,profile.id,stage,flow.process,source,
                              [dict(ir=ir,dataflow=df) for ir,df in zip(lifted,data)],dict(session.evidence.records),usage)
    return session.memo('advanced_report:'+stage,recover)
