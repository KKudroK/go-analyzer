"""Bounded work and provenance shared by the advanced analysis stages."""
from dataclasses import dataclass,field,asdict
import hashlib,json

@dataclass(frozen=True)
class AdvancedLimits:
    max_ir_ops: int = 1000000
    max_expression_nodes: int = 2000000
    max_ssa_values: int = 1000000
    max_memory_cells: int = 50000
    max_def_use_edges: int = 2000000
    max_worklist_updates: int = 1000000
    max_block_updates: int = 64
    max_signature_bindings: int = 10000
    max_signature_nodes: int = 100000
    max_abi_components: int = 100000
    max_metadata_records: int = 100000
    max_funcdata_bytes: int = 16 * 1024 * 1024
    max_call_observations: int = 100000
    max_summary_nodes: int = 100000
    max_model_bytes: int = 65536
    max_summary_rounds: int = 32
    max_taint_labels: int = 256
    max_taint_facts: int = 1000000
    max_taint_steps: int = 2000000
    max_taint_call_depth: int = 32
    max_witness_nodes: int = 100000
    max_pseudocode_nodes: int = 1000000
    max_effect_bindings: int = 1000000
    max_go_nodes: int = 1000000
    max_go_rewrite_steps: int = 2000000
    max_go_region_steps: int = 1000000
    max_go_expression_depth: int = 64
    def __post_init__(self):
        for name,f in self.__dataclass_fields__.items():
            v=getattr(self,name)
            if type(v) is not int or not 1<=v<=f.default*16:raise ValueError(name+' outside bounded range')

class AdvancedLimit(Exception):pass

@dataclass
class AdvancedBudget:
    limits: AdvancedLimits = field(default_factory=AdvancedLimits)
    used: dict = field(default_factory=dict)
    stops: list = field(default_factory=list)
    _allocation: object = field(default=None,init=False,repr=False)
    @property
    def allocated(self):return self._allocation is not None
    def configure_allocations(self,groups):
        if self._allocation is not None:
            if self._allocation.groups!=groups:raise ValueError('advanced allocation cannot change within a session')
            return
        if self.used:raise ValueError('advanced allocation must precede charged work')
        from .analysis_budget import Allocations
        self._allocation=Allocations(self,groups)
    def stage(self,name):return self._allocation.stage(name) if self._allocation else self
    def for_function(self,identity):
        if self._allocation:raise ValueError('select an advanced stage before allocating a function')
        return self
    def take(self,kind,count=1):
        if type(count) is not int or count<0:raise ValueError('invalid work count')
        if self.used.get(kind,0)+count>getattr(self.limits,'max_'+kind):
            reason=kind+'_limit'
            if reason not in self.stops:self.stops.append(reason)
            raise AdvancedLimit(reason)
        self.used[kind]=self.used.get(kind,0)+count
    def summary(self):
        if self._allocation:
            for account in self._allocation.accounts:
                for reason in account.stops:
                    if reason not in self.stops:self.stops.append(reason)
        result=dict(used=dict(self.used),limits=asdict(self.limits),stops=list(self.stops))
        if self._allocation:result['allocation']=self._allocation.summary()
        return result

class EvidenceStore:
    def __init__(self,session_token):self.session_token=session_token;self.records={}
    def instruction(self,identity,pc,bytes_hex,provenance):
        row=dict(session_token=self.session_token,kind='captured_instruction',identity=list(identity),pc=pc,
                 bytes_hex=bytes_hex,provenance=provenance)
        key=hashlib.sha256(json.dumps(row,sort_keys=True,separators=(',',':')).encode()).hexdigest()[:32]
        self.records.setdefault(key,row);return key

@dataclass
class StageStatus:
    processing: bool = False
    coverage: bool = False
    convergence: bool | None = None
    issues: list = field(default_factory=list)
    @property
    def complete(self):return self.processing and self.coverage and self.convergence is not False and not self.issues
    def to_dict(self):return dict(complete=self.complete,**asdict(self))

