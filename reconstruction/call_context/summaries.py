"""Bounded, session-bound machine summaries and caller reanalysis.

Summaries express normal-return machine effects over entry registers/memory.
They do not assign source argument roles and never consume snapshot values.
"""
from dataclasses import dataclass,field
import hashlib,json
from reconstruction.instruction_ir.models import Expr
from reconstruction.instruction_ir.registers import CANONICAL
from shared.analysis import AdvancedLimit
from reconstruction.data_flow import analyze_function


def unknown(width):return Expr('unknown',width,name='conservative_callee_effect')
def reg(name):return Expr('reg',CANONICAL[name],name=name)
def const(value,width=64):return Expr('const',width,value=value)
def expr_dict(expr):return expr.to_dict()

@dataclass
class FunctionSummary:
    identity: tuple
    session_token: str
    registers: dict = field(default_factory=dict)
    writes: list = field(default_factory=list)
    memory_unknown: bool = True
    normal_stack: bool = False
    stored_input_registers: list = field(default_factory=list)
    status: str = 'unknown'
    revision: int = 0
    issues: list = field(default_factory=list)
    def semantic(self):
        return dict(registers={k:expr_dict(v) for k,v in self.registers.items()},
            writes=[dict(address=expr_dict(a),value=expr_dict(v),width=w) for a,v,w in self.writes],
            memory_unknown=self.memory_unknown,normal_stack=self.normal_stack,status=self.status,
            stored_input_registers=self.stored_input_registers)
    def digest(self):return hashlib.sha256(json.dumps(self.semantic(),sort_keys=True).encode()).hexdigest()
    def to_dict(self):return dict(identity=list(self.identity),session_token=self.session_token,revision=self.revision,
        issues=self.issues,**self.semantic())

@dataclass
class InterproceduralReport:
    session_token: str
    dataflow_reports: dict = field(default_factory=dict)
    summaries: dict = field(default_factory=dict)
    call_context: list = field(default_factory=list)
    revision: int = 0
    converged: bool = False
    analysis_counts: dict = field(default_factory=dict)
    issues: list = field(default_factory=list)
    observations: dict = field(default_factory=lambda:dict(status='not_requested',items=[]))
    signatures: object = None
    def to_dict(self):
        return dict(session_token=self.session_token,revision=self.revision,converged=self.converged,
            summaries=[s.to_dict() for s in self.summaries.values()],call_context=self.call_context,
            analysis_counts=[dict(identity=list(k),count=v) for k,v in self.analysis_counts.items()],
            signatures=None if self.signatures is None else self.signatures.to_dict(),
            observations=self.observations,issues=self.issues,execution_history=False,snapshot_values_used_in_static_analysis=False)

class Exporter:
    def __init__(self,report,budget):self.report=report;self.budget=budget;self.cache={};self.active=set()
    def entry_memory(self,ident,seen=None):
        seen=set() if seen is None else seen
        if ident in seen:return False
        seen.add(ident);v=self.report.values[ident]
        if v['kind']=='entry_memory':return True
        return v['kind'] in ('phi','memory_checkpoint') and all(self.entry_memory(i,set(seen)) for i in v.get('operands',[]))
    def identity_input(self,ident):
        visited=set();roots=set();pending=[ident]
        while pending:
            ident=pending.pop()
            if ident in visited:continue
            visited.add(ident);self.budget.take('summary_nodes');v=self.report.values[ident]
            if v['kind']=='entry':roots.add(v['detail']['machine_register'])
            elif v['kind'] in ('definition','phi'):pending.extend(v.get('operands',[]))
            elif v['kind']=='load' and (v.get('detail') or {}).get('passthrough'):pending.append(v['detail']['passthrough'])
            else:return None
        return reg(next(iter(roots))) if len(roots)==1 else None
    def export(self,ident,depth=0):
        if ident in self.cache:return self.cache[ident]
        self.budget.take('summary_nodes');v=self.report.values[ident];w=v['width']
        if ident in self.active or depth>=64:return unknown(w)
        self.active.add(ident)
        try:
            operands=v.get('operands',v['dependencies']);kind=v['kind'];detail=v.get('detail') or {}
            identity=self.identity_input(ident)
            if v['constant'] is not None:result=const(v['constant'],w)
            elif identity is not None:result=identity
            elif kind=='entry':result=reg(detail['machine_register'])
            elif kind=='load':
                cells=detail.get('load_cells',[])
                if len(cells)==w//8 and cells and all(cells):
                    result=Expr('assemble_le',w,tuple(self.export(i,depth+1) for i in cells))
                elif len(operands)>=2 and self.entry_memory(operands[1]):result=Expr('load',w,(self.export(operands[0],depth+1),))
                else:result=unknown(w)
            elif kind=='memory_byte':result=Expr('extract',w,(self.export(operands[0],depth+1),),value=detail['source_bit'])
            elif kind in ('definition','phi'):
                xs=[self.export(i,depth+1) for i in operands];result=xs[0] if xs and all(x==xs[0] for x in xs) else unknown(w)
            elif kind in ('add','sub','and','or','xor','not','extract','insert','zext','trunc','sext','eq','ult','slt','parity','shl','shr','sar','shift_cf','ite','assemble_le'):
                xs=tuple(self.export(i,depth+1) for i in operands)
                # Bound recursive algebra instead of growing expressions on each summary round.
                result=unknown(w) if any(x.op=='unknown' for x in xs) else Expr(kind,w,xs,value=detail.get('parameter'),name=detail.get('name'))
            else:result=unknown(w)
            self.cache[ident]=result;return result
        finally:self.active.remove(ident)
    def address(self,base,offset):
        if base=='absolute':return const(offset)
        if base=='entry_sp':root=reg('rsp')
        elif base.startswith('input_register:'):root=reg(base.split(':',1)[1])
        else:return unknown(64)
        return root if not offset else Expr('add',64,(root,const(offset)))

def summarize(ir,df,abi,budget):
    result=FunctionSummary(ir.identity,ir.session_token,revision=df.revision)
    if not abi or not df.status.convergence or not df.status.processing or not df.returns:
        result.issues=['unsupported_abi_or_incomplete_return_graph'];return result
    x=Exporter(df,budget);returns=df.returns
    result.normal_stack=all(df.values[r['state']['registers']['rsp']]['address']==dict(base='entry_sp',offset=0) for r in returns)
    if not result.normal_stack:result.issues=['unproven_normal_stack_return'];return result
    for name in CANONICAL:
        vals=[x.export(r['state']['registers'][name]) for r in returns]
        result.registers[name]=vals[0] if all(v==vals[0] for v in vals) else unknown(CANONICAL[name])
    result.memory_unknown=any(r['state']['memory_unknown'] for r in returns)
    writes=set().union(*(set(map(tuple,r['state']['may_writes'])) for r in returns))
    cells=[{(c['base'],c['offset']):c['value'] for c in r['state']['cells']} for r in returns]
    inputs=set()
    def roots(expr):
        if expr.op=='reg':inputs.add(expr.name)
        for a in expr.args:roots(a)
    for base,offset in sorted(writes):
        vals=[x.export(c[(base,offset)]) if (base,offset) in c else unknown(8) for c in cells]
        value=vals[0] if all(v==vals[0] for v in vals) else unknown(8)
        roots(value);result.writes.append((x.address(base,offset),value,8))
    result.stored_input_registers=sorted(inputs)
    result.status='partial' if result.memory_unknown or not df.status.coverage else 'modeled'
    return result

def invalidate(df,reason):
    df.status.convergence=False;df.status.coverage=False;df.status.issues.append(reason)
    df.bindings_status.convergence=False;df.bindings_status.issues.append(reason)
    for v in df.values.values():v.update(constant=None,address=None,fact_status='invalidated_summary_nonconverged')
    # Dependency graph survives; provisional register/memory facts do not.
    df.observed_states.clear();df.pruned_edges.clear()
    def clear_facts(value):
        if isinstance(value,dict):
            if 'value' in value and 'constant' in value and 'address' in value:
                value.update(constant=None,address=None,fact_status='invalidated_summary_nonconverged')
            for child in value.values():clear_facts(child)
        elif isinstance(value,list):
            for child in value:clear_facts(child)
    clear_facts(df.calls);clear_facts(df.returns)
    for call in df.calls:
        call['fact_status']='invalidated_summary_nonconverged'
        if 'summary_status' in call:call['summary_status']='invalidated_summary_nonconverged'
        call.pop('summary_digest',None)
        if 'modeled_bytes' in call:call['modeled_bytes']=None

def solve_program(ir_reports,call_sites,signatures,*,abi_functions,budget,models=None,observed_pcs=None):
    from .effects import CallEffects
    token=signatures.session_token;irs={x.identity:x for x in ir_reports}
    if len(irs)!=len(ir_reports):raise ValueError('duplicate IR identity')
    if any(x.session_token!=token for x in irs.values()):raise ValueError('mixed analysis sessions')
    report=InterproceduralReport(token,signatures=signatures)
    report.summaries={k:FunctionSummary(k,token) for k in irs};report.analysis_counts={k:0 for k in irs}
    bindings={k:{} for k in irs}
    for call in call_sites:
        caller=tuple(call['caller']);target=call.get('callee') or {};callee=(target.get('module_address'),target.get('index'))
        if caller not in irs:continue
        eligible=(call.get('target_kind')=='entry' and call.get('boundary_status')=='verified' and call.get('status')=='resolved'
                  and callee in irs and irs[callee].function['entry_pc']==target.get('entry_pc'))
        instruction=next((i for i in irs[caller].instructions if i.pc==call['address']),None)
        effects=[] if instruction is None else [e for e in instruction.effects if e.kind=='call']
        expected=target.get('entry_pc')
        eligible=(eligible and instruction is not None and instruction.supported and len(effects)==1 and effects[0].expr.op=='const'
            and effects[0].expr.width==64 and effects[0].expr.value==expected
            and call.get('target',expected)==expected and call.get('form','direct')=='direct')
        bindings[caller][call['address']]=callee if eligible else None
    if budget.allocated:
        from .allocated_summaries import solve_allocated
        return solve_allocated(report,irs,bindings,abi_functions,budget,models,observed_pcs)
    try:
        for revision in range(1,budget.limits.max_summary_rounds+1):
            previous=report.summaries;updated={};reports={};report.revision=revision
            for key,ir in irs.items():
                effects=CallEffects(token,key,revision,{pc:previous.get(k) for pc,k in bindings[key].items()},models=(models or {}).get(key,{}))
                df=analyze_function(ir,summaries=effects,budget=budget,observe_pcs=(observed_pcs or {}).get(key,()))
                report.analysis_counts[key]+=1;reports[key]=df
                updated[key]=summarize(ir,df,key in abi_functions,budget)
            report.dataflow_reports=reports;report.summaries=updated
            if all(updated[k].digest()==previous[k].digest() for k in irs):report.converged=True;break
        if not report.converged:report.issues.append('summary_rounds_limit')
    except AdvancedLimit as exc:report.issues.append(str(exc))
    if not report.converged:
        for df in report.dataflow_reports.values():
            invalidate(df,'summary_nonconverged');df.revision=report.revision
        report.summaries={k:FunctionSummary(k,token,revision=report.revision,issues=['summary_nonconverged']) for k in irs}
        # Keep IR and prior dependency evidence even if a limit stops the first round.
        for key,ir in irs.items():
            if key not in report.dataflow_reports:
                from reconstruction.data_flow.models import DataFlowReport
                df=DataFlowReport(key,token,revision=report.revision);invalidate(df,'summary_nonconverged');report.dataflow_reports[key]=df
    for key,df in report.dataflow_reports.items():
        for call in df.calls:
            if 'summary_revision' in call:
                call['consumed_summary_revision']=call['summary_revision'];call['summary_revision']=report.revision
            report.call_context.append(dict(identity=list(key),revision=report.revision,**call))
    return report
