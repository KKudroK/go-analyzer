"""Additive API over the canonical final machine analysis; no new memory reads."""
from reconstruction.call_context.models import SignatureIndex
from reconstruction.taint_analysis.solve import check_revision
from reconstruction.pseudocode import recover_pseudocode
from reconstruction.go_pseudocode.models import GoReport
from reconstruction.go_pseudocode.build import build_function
from reconstruction.go_pseudocode.signatures import bind_roles
from reconstruction.go_pseudocode.rewrite import simplify
from presentation.go_pseudocode.render import render_function
from reconstruction.go_pseudocode.variables import recover_variables
from reconstruction.go_pseudocode.types import bind_types
from reconstruction.go_pseudocode.structure import structure
from reconstruction.go_pseudocode.runtime_folds import fold_runtime
from reconstruction.go_pseudocode.evidence import EvidenceIndex,connect


def recover_go_pseudocode(irs,final_dataflow,calls=None,*,budget,signatures=None,taint=None,type_index=None,machine=None,presentation=None):
    token,revision=check_revision(irs,final_dataflow,calls,{'scope':'local'})
    if signatures is not None and signatures.session_token!=token:raise ValueError('mixed Go signature session')
    if calls is not None:
        if signatures is not None and signatures is not calls.signatures:raise ValueError('canonical call signatures required')
        signatures=calls.signatures
    signatures=signatures or SignatureIndex(token)
    if taint is not None and (taint.session_token!=token or taint.revision!=revision):raise ValueError('mixed taint session/revision')
    # Build the existing auditable fallback before spending presentation budgets.
    if machine is None:machine=recover_pseudocode(irs,final_dataflow,calls,taint,budget=budget.stage('machine'))
    elif ((machine.session_token,machine.revision)!=(token,revision)
          or {tuple(f['identity']) for f in machine.functions}!=set(final_dataflow)):
        raise ValueError('machine presentation input/session/revision mismatch')
    result=GoReport(token,revision,machine=machine);raw={tuple(f['identity']):f for f in machine.functions}
    evidence=EvidenceIndex(irs,taint,calls,budget)
    stage_budget=budget
    for ir in irs:
        budget=stage_budget.for_function(ir.identity)
        df=final_dataflow[ir.identity];f=build_function(ir,df,budget=budget)
        if presentation is not None:
            from copy import deepcopy
            context=presentation.get(ir.identity,{})
            if context and (context.get('session_token')!=token or tuple(context.get('identity',()))!=ir.identity):
                raise ValueError('Go presentation input/session mismatch')
            f.presentation=deepcopy(context)
        bind_roles(f,df,signatures,[] if calls is None else calls.call_context,budget=budget)
        simplify(f,budget=budget);recover_variables(f,df,budget=budget);bind_types(f,type_index,budget=budget)
        structure(f,budget=budget);fold_runtime(f,calls,budget=budget);render_function(f,budget=budget)
        if f.mode=='machine_fallback':
            f.text='// Go-like fallback: '+f.fallback_reason+'\n'+raw[ir.identity]['text']
            f.line_map=[]
        connect(f,ir,df,raw[ir.identity],evidence,budget=budget)
        result.functions.append(f)
    result.status.processing=bool(result.functions) and all(f.status.processing for f in result.functions)
    result.status.coverage=bool(result.functions) and all(f.status.coverage and f.mode=='go_like' for f in result.functions)
    result.status.convergence=all(f.status.convergence is True for f in result.functions)
    result.status.issues=list(dict.fromkeys(issue for f in result.functions for issue in f.status.issues))
    return result
