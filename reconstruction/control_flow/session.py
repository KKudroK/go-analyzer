"""Decode requested batches once, keeping a shared catalog and work budgets."""
from reconstruction.code_recovery import CodeBudget, CodeLimits, extract_function_bytes
from reconstruction.code_recovery.models import FunctionCode
from reconstruction.code_recovery.recovery import _annotate
from shared.runtime_state import BudgetExceeded
from shared.runtime_state.reader import BudgetMemory
from .models import GraphBudget,GraphLimits
from .instructions import DetailDecoder
from .decode import decode_reachable_function
from .cfg import build_cfg
from .calls import FunctionIndex,InstructionIndex,resolve_calls


class CodeSession:
    def __init__(self,memory,catalog,*,runtime_budget,code_limits=None,graph_limits=None,code_budget=None,graph_budget=None,function_order=None):
        self.memory=BudgetMemory(memory,runtime_budget);self.catalog=catalog
        self.code_budget=code_budget or CodeBudget(code_limits or CodeLimits());self.graph_budget=graph_budget or GraphBudget(graph_limits or GraphLimits())
        self.detail=DetailDecoder()
        self.function_index=FunctionIndex(catalog.function_reports)
        self.flows={};self.calls=[];self.attempted=set();self.issues=[]
        self.function_order=function_order or sorted
        self.pc_functions={a:{f['index']:f for f in p.functions} for a,p in catalog.pc_reports.items()}

    def analyze(self,keys):
        new=[]
        for key in self.function_order(set(keys)-self.attempted):
            self.attempted.add(key)
            entry=self.catalog.entries.get(key);pc=self.catalog.pc_reports.get(key[0])
            if entry is None or pc is None:
                self.issues.append(dict(identity=list(key),reason='missing_catalog_or_pc_report'));continue
            fn=entry.function
            if key in self.catalog.ambiguous:
                fn=dict(fn,issues=fn['issues']+[dict(code='ambiguous_function_ranges',status='invalid')])
            try:
                extracted=extract_function_bytes(self.memory,fn,budget=self.code_budget)
                decoded,instructions=decode_reachable_function(extracted,decoder=self.detail,
                    code_budget=self.code_budget,graph_budget=self.graph_budget)
                item=FunctionCode(extracted,decoded)
                _annotate(item,pc,self.pc_functions[key[0]].get(key[1]))
                for row,instruction in zip(decoded.instructions,instructions.instructions):
                    instruction.annotation_index=row.get('annotation_index')
                account=self.graph_budget.for_function(key,instruction_count=len(instructions.instructions))
                flow=build_cfg(item,instructions,budget=account);flow.module_address=key[0]
                self.flows[key]=flow;new.append(flow)
            except BudgetExceeded as exc:
                self.issues.append(dict(identity=list(key),reason=str(exc)));break
        calls=resolve_calls(new,self.function_index,budget=self.graph_budget)
        self.calls.extend(calls)
        return new,calls

    def finalize(self):
        # Existing call records were already charged. Reconcile their boundary
        # evidence once after all selected callees have been decoded.
        indexes={k:InstructionIndex(f) for k,f in self.flows.items() if f.anchor_status!='rejected'}
        for call in self.calls:
            if not call.callee or call.target is None:continue
            key=(call.callee['module_address'],call.callee['index'])
            if key not in indexes:continue
            call.boundary_status=indexes[key].boundary(call.target)
            if call.boundary_status=='inside_instruction':
                call.status,call.reason='conflict','target_inside_instruction'
        return list(self.flows.values()),self.calls
