"""IR and local dependencies over one cached core/manifest analysis session."""
from dataclasses import replace
from application.session import AnalysisSession,AnalysisSettings
from application.control_flow_recovery import recover_control_flow
from reconstruction.instruction_ir import lift_function
from reconstruction.data_flow import analyze_function
from .models import AdvancedReport

def analyze_code(memory,*,profile,stage='dataflow',scope_request=None,module_addresses=None,
                 limits=None,settings=None,session=None,with_objects=None,signature_hints=None,taint_policy=None,pseudocode_style=None):
    if stage not in ('ir','dataflow','calls','taint','pseudocode'):raise ValueError('supported stages: ir, dataflow, calls, taint, pseudocode')
    import json
    hint_json=None if signature_hints is None else json.dumps(signature_hints,sort_keys=True,separators=(',',':'))
    policy_json=None if taint_policy is None else json.dumps(taint_policy,sort_keys=True,separators=(',',':'))
    if pseudocode_style is not None and stage!='pseudocode':raise ValueError('pseudocode style requires pseudocode stage')
    options=dict(pseudocode_style=pseudocode_style,taint_policy_json=policy_json,scope_request=scope_request,module_addresses=module_addresses,advanced_limits=limits,with_objects=with_objects,signature_hints_json=hint_json)
    if session is None:
        configured=settings or AnalysisSettings()
        configured=replace(configured,**{k:v for k,v in options.items() if v is not None})
        session=AnalysisSession(memory,profile=profile,settings=configured)
    else:
        session.require_same_input(memory,profile);session.require_options(**options)
        if settings is not None and settings!=session.settings:raise ValueError('analysis session settings mismatch')
    if stage=='taint' and session.settings.taint_policy_json is None:raise ValueError('taint stage requires a taint policy')
    if stage in ('ir','dataflow','calls') and session.settings.taint_policy_json is not None:raise ValueError('taint policy requires taint or pseudocode stage')
    def recover():
        flow=recover_control_flow(memory,profile=profile,session=session)
        functions=flow.functions
        if session.settings.allocate_advanced_budget:
            from application.analysis_scheduling import schedule_functions
            functions=schedule_functions(session,functions)
        ir_budget=session.advanced_budget.stage('ir')
        lifted=session.memo('instruction_ir',lambda:[lift_function(f,evidence=session.evidence,budget=ir_budget.for_function(f.key))
                                                    for f in functions])
        # Phase 1 does not guess a callee's convention from its name or entry address.
        data=session.memo('data_flow',lambda:[analyze_function(ir,budget=session.advanced_budget.stage('dataflow').for_function(ir.identity)) for ir in lifted]) if stage=='dataflow' else [None]*len(lifted)
        calls=None
        if stage in ('calls','taint','pseudocode'):
            from application.call_analysis import analyze_calls
            calls=session.memo('interprocedural',lambda:analyze_calls(session,lifted,flow))
            data=[calls.dataflow_reports[ir.identity] for ir in lifted]
        taint=None;pseudo=None;go=None
        if stage in ('taint','pseudocode') and session.settings.taint_policy_json is not None:
            from reconstruction.taint_analysis import analyze_taint
            taint=session.memo('taint',lambda:analyze_taint(lifted,calls.dataflow_reports,calls,json.loads(session.settings.taint_policy_json),
                budget=session.advanced_budget.stage('taint'),catalog=session.get_catalog(),evidence=session.evidence.records))
        if stage=='pseudocode':
            from reconstruction.pseudocode import recover_pseudocode
            pseudo=session.memo('pseudocode',lambda:recover_pseudocode(lifted,calls.dataflow_reports,calls,taint,budget=session.advanced_budget.stage('machine')))
            if session.settings.pseudocode_style=='go':
                from application.go_pseudocode_recovery import recover_go_pseudocode
                from reconstruction.go_pseudocode.types import TypeContext
                types=session.memo('go_type_context',lambda:TypeContext.from_session(session))
                from application.go_presentation import recover_presentation
                presentation=session.memo('go_presentation',lambda:recover_presentation(session,flow,calls,types))
                go=session.memo('go_pseudocode',lambda:recover_go_pseudocode(lifted,calls.dataflow_reports,calls,
                    taint=taint,type_index=types,machine=pseudo,presentation=presentation,budget=session.advanced_budget.stage('go')))
        source=flow.to_dict()
        source={k:source[k] for k in ('completion','discovery','sources','analysis_scope','calls','observations',
                                      'goroutines','unmatched_selectors','unprocessed_functions','issues')}
        usage=dict(flow.usage,advanced=session.advanced_budget.summary())
        return AdvancedReport(session.token,profile.id,stage,flow.process,source,
                              [dict(ir=ir,dataflow=df) for ir,df in zip(lifted,data)],dict(session.evidence.records),usage,calls,taint,pseudo,go)
    return session.memo('advanced_report:'+stage,recover)
