"""Opt-in pinned runtime models. A symbol name alone never enables a model."""
from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files
import hashlib,json,re
from reconstruction.instruction_ir.models import Expr
from shared.analysis import AdvancedLimit
from shared.runtime_state.profiles import supports_go_version
from reconstruction.data_flow.memory import location

@lru_cache(maxsize=1)
def registry():return json.loads(files('reconstruction.call_context').joinpath('data/runtime-go1.26.0-linux-amd64.json').read_text())

def verified_model(name,code,version,exact_entry,spec=None):
    spec=spec or registry();record=spec['models'].get(name)
    if not supports_go_version(version) or not exact_entry or record is None:return None
    digest=hashlib.sha256(code).hexdigest()
    if len(code)!=record['length'] or digest not in record['sha256']:return None
    return dict(verified=True,kind=record['kind'],profile=spec['profile'],go_version=version,name=name,sha256=digest,length=len(code),basis='pinned_compiler_full_function_bytes')

def shifted(solver,base,delta,key,pc,evidence):
    from reconstruction.instruction_ir.evaluate import signed,mask
    address=None if base.address is None else (base.address[0],signed((base.address[1]+delta)&mask(64),64))
    return solver.values.define(key,64,'model_address',[base],constant=None if base.constant is None else (base.constant+delta)&mask(64),address=address,
        pc=pc,evidence=evidence,detail=dict(offset=delta))

def clobber(solver,state,before,key,pc,evidence):
    saved=(state.memory,dict(state.cells),set(state.may_writes),state.memory_unknown)
    solver.havoc(state,before,key,pc,evidence,'go_internal')
    state.memory,state.cells,state.may_writes,state.memory_unknown=saved

def push_return(solver,state,before,key,pc,evidence):
    address=shifted(solver,before.registers['rsp'],-8,(key,'return_slot'),pc,evidence)
    value=solver.values.define((key,'return_pc'),64,'const',constant=solver.call_rows[pc]['return_pc'],pc=pc,evidence=evidence)
    solver.mem.store(state,address,value,64,(key,'return_pc_write'),pc=pc,evidence=evidence)

@dataclass
class MemoryModel:
    kind: str
    proof: dict
    def apply(self,solver,state,before,key,pc,evidence):
        count=before.registers['rcx' if self.kind=='memmove' else 'rbx'].constant
        dest=before.registers['rax'];src=before.registers['rbx']
        if count is None or count>solver.budget.limits.max_model_bytes or (count and (location(dest) is None or self.kind=='memmove' and location(src) is None)):
            solver.havoc(state,before,key,pc,evidence,'go_internal');solver.boundary(pc,'runtime_model','unproven_memory_model_bounds',evidence);return True
        try:solver.budget.take('model_bytes',count)
        except AdvancedLimit:
            solver.havoc(state,before,key,pc,evidence,'go_internal');solver.boundary(pc,'runtime_model','model_bytes_limit',evidence);return True
        # Read all source bytes before writing any destination byte (memmove overlap).
        entry=before.copy();push_return(solver,entry,before,(key,'entry'),pc,evidence)
        values=[]
        for i in range(count):
            if self.kind=='memmove':
                address=shifted(solver,src,i,(key,'source',i),pc,evidence)
                values.append(solver.mem.load(entry,address,8,(key,'read',i),pc=pc,evidence=evidence))
            else:values.append(solver.values.define((key,'zero'),8,'const',constant=0,pc=pc,evidence=evidence))
        clobber(solver,state,before,key,pc,evidence);push_return(solver,state,before,key,pc,evidence)
        for i,value in enumerate(values):
            address=shifted(solver,dest,i,(key,'destination',i),pc,evidence)
            solver.mem.store(state,address,value,8,(key,'model_write',i),pc=pc,evidence=evidence)
        solver.call_rows[pc].update(runtime_model=self.kind,model_evidence=self.proof,modeled_bytes=count,roles='versioned_runtime_model')
        return True

# Small-frame amd64 compiler retry pattern; larger/unfamiliar patterns remain boundaries.
_SLOT=re.compile(r'qword ptr \[rsp \+ (0x[0-9a-f]+|[0-9]+)\]')
_REGS={'rax','rbx','rcx','rdi','rsi','r8','r9','r10','r11','rdx'}
def validate_retry(instructions,pc,entry):
    xs=sorted(instructions,key=lambda x:x.address);by={x.address:i for i,x in enumerate(xs)}
    if entry not in by or pc not in by:return None
    e=by[entry];i=by[pc]
    if e+1>=len(xs) or xs[e].mnemonic!='cmp' or xs[e].op_str!='rsp, qword ptr [r14 + 0x10]':return None
    guard=xs[e+1]
    if guard.mnemonic not in ('jbe','jna') or guard.target not in by:return None
    start=by[guard.target]
    if start>i or xs[i].mnemonic!='call':return None
    saves=[];used=set()
    for ins in xs[start:i]:
        if ins.mnemonic=='nop':continue
        pair=ins.op_str.split(', ')
        if ins.mnemonic!='mov' or len(pair)!=2 or pair[1] not in _REGS:return None
        match=_SLOT.fullmatch(pair[0])
        if not match:return None
        offset=int(match[1],0)
        if offset<8 or offset%8 or offset in used:return None
        used.add(offset);saves.append((pair[1],pair[0]))
    if i+len(saves)+1>=len(xs):return None
    for j,(reg,slot) in enumerate(saves):
        ins=xs[i+1+j]
        if ins.mnemonic!='mov' or ins.op_str!=reg+', '+slot:return None
    end=xs[i+len(saves)+1]
    if end.mnemonic!='jmp' or end.target!=entry:return None
    sequence=xs[start:i+len(saves)+2]
    if any(a.end!=b.address for a,b in zip(sequence,sequence[1:])):return None
    return dict(guard=guard.address,retry_start=guard.target,call=pc,reentry=end.address,saved_registers=[r for r,_ in saves],
                basis='matched_guard_save_call_restore_reentry',stack_semantics='logical_entry_relative_rebase')

@dataclass
class RetryModel:
    proof: dict
    def apply(self,solver,state,before,key,pc,evidence):
        if before.registers['rsp'].address!=('entry_sp',0):return False
        clobber(solver,state,before,key,pc,evidence)
        # Stack is copied/rebased by the runtime. Keep symbolic stack bytes, never
        # absolute memory cells or an assertion that the physical SP is unchanged.
        state.cells={k:v for k,v in state.cells.items() if k[0]=='entry_sp' and 0<=k[1]<(1<<63)}
        state.memory=solver.values.define((key,'stack_growth_memory'),0,'unknown_memory',
            [before.memory]+list(before.registers.values()),pc=pc,evidence=evidence)
        state.memory_unknown=True
        solver.call_rows[pc].update(runtime_model='morestack_retry',stack_rebased=True,model_evidence=self.proof)
        return True
