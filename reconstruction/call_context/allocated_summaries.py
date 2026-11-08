"""Retire limited functions conservatively without discarding independent facts."""
from shared.analysis import AdvancedLimit
from reconstruction.data_flow import analyze_function
from reconstruction.data_flow.models import DataFlowReport
from .effects import CallEffects
from .summaries import FunctionSummary,summarize,invalidate


def solve_allocated(report,irs,bindings,abi_functions,budget,models,observed_pcs):
    token=report.session_token;retired=set();consumed={};changed=set(irs);fixed=False
    dependents={k:set() for k in irs}
    for caller,sites in bindings.items():
        for callee in sites.values():
            if callee in dependents:dependents[callee].add(caller)
    for revision in range(1,budget.limits.max_summary_rounds+1):
        previous=report.summaries;updated={};report.revision=revision
        for key,ir in irs.items():
            if key in retired:
                updated[key]=previous[key];continue
            fingerprints={pc:previous[k].digest() if k in previous else None for pc,k in bindings[key].items()}
            if key in report.dataflow_reports and consumed[key]==fingerprints:
                updated[key]=previous[key];continue
            work=budget.for_function(key)
            effects=CallEffects(token,key,revision,{pc:previous.get(k) for pc,k in bindings[key].items()},models=(models or {}).get(key,{}))
            try:
                df=analyze_function(ir,summaries=effects,budget=work,observe_pcs=(observed_pcs or {}).get(key,()))
                report.analysis_counts[key]+=1;report.dataflow_reports[key]=df;consumed[key]=fingerprints
                if df.status.convergence is not True:
                    raise AdvancedLimit(df.status.issues[-1] if df.status.issues else 'function_dataflow_incomplete')
                updated[key]=summarize(ir,df,key in abi_functions,work)
            except AdvancedLimit as exc:
                reason=str(exc);retired.add(key)
                df=report.dataflow_reports.setdefault(key,DataFlowReport(key,token,revision=revision))
                invalidate(df,'function_analysis_limited')
                if reason not in df.status.issues:df.status.issues.append(reason)
                updated[key]=FunctionSummary(key,token,revision=revision,issues=['function_analysis_limited',reason])
                if 'function_analysis_limited' not in report.issues:report.issues.append('function_analysis_limited')
        report.summaries=updated
        changed={k for k in irs if updated[k].digest()!=previous[k].digest()}
        if not changed:
            fixed=True;break
    if not fixed:
        report.issues.append('summary_rounds_limit')
        # Facts that consumed a changing callee are provisional. Unrelated stable
        # components keep their results; no snapshot values enter this decision.
        invalid=set(changed);pending=list(changed)
        while pending:
            for caller in dependents[pending.pop()]:
                if caller not in invalid:invalid.add(caller);pending.append(caller)
        for key in invalid:
            invalidate(report.dataflow_reports[key],'summary_nonconverged')
            report.summaries[key]=FunctionSummary(key,token,issues=['summary_nonconverged'])
    report.converged=fixed and not retired
    for summary in report.summaries.values():summary.revision=report.revision
    for key,df in report.dataflow_reports.items():
        df.revision=report.revision
        for call in df.calls:
            if 'summary_revision' in call:
                call['consumed_summary_revision']=call['summary_revision'];call['summary_revision']=report.revision
            report.call_context.append(dict(identity=list(key),revision=report.revision,**call))
    return report
