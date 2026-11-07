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
    def take(self,kind,count=1):
        if type(count) is not int or count<0:raise ValueError('invalid work count')
        if self.used.get(kind,0)+count>getattr(self.limits,'max_'+kind):
            reason=kind+'_limit'
            if reason not in self.stops:self.stops.append(reason)
            raise AdvancedLimit(reason)
        self.used[kind]=self.used.get(kind,0)+count
    def summary(self):return dict(used=dict(self.used),limits=asdict(self.limits),stops=list(self.stops))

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

@dataclass
class AdvancedReport:
    session_token: str
    profile: str
    stage: str
    process: dict
    source: dict
    functions: list
    evidence: dict
    usage: dict
    interprocedural: object = None
    taint: object = None
    pseudocode: object = None
    go_pseudocode: object = None
    @property
    def complete(self):
        if any(stage is not None and not stage.status.complete for stage in (self.taint,self.pseudocode,self.go_pseudocode)):return False
        if self.interprocedural is not None and (not self.interprocedural.converged or self.interprocedural.issues or self.interprocedural.observations['status'] not in ('complete','not_requested')):return False
        source=self.source['completion']
        return (bool(self.functions) and not self.source['issues'] and not self.source['unmatched_selectors']
            and not self.source['unprocessed_functions']
            and all(source.get(k) is True for k in ('source','processing','cfg_closed','selection'))
            and source.get('observations') in ('not_requested','complete')
            and all(row['ir'].status.complete and (self.stage=='ir' or row['dataflow'].status.complete) for row in self.functions))
    def to_dict(self):
        return dict(kind='advanced_code_analysis',schema_version=1,session_token=self.session_token,
            layout_profile=self.profile,profile_basis='explicit_user_selection',stage=self.stage,process=self.process,
            complete=self.complete,
            scope=dict(execution_history=False,source_reconstruction=False,snapshot_values_used=False,
                dependencies='interprocedural_path_insensitive' if self.interprocedural else 'intraprocedural_path_insensitive',
                call_effects='bounded_summaries_with_unknown_boundaries' if self.interprocedural else 'conservative_unknown',
                abi_argument_roles='evidence_bound_layouts' if self.interprocedural else 'not_implemented',taint='explicit_flow' if self.taint else 'not_requested',pseudocode='machine_level' if self.pseudocode else 'not_requested'),
            source=self.source,functions=[dict(ir=row['ir'].to_dict(),
                dataflow=None if row['dataflow'] is None else row['dataflow'].to_dict()) for row in self.functions],
            interprocedural=None if self.interprocedural is None else self.interprocedural.to_dict(),
            taint=None if self.taint is None else self.taint.to_dict(),
            pseudocode=None if self.pseudocode is None else self.pseudocode.to_dict(),
            pseudocode_style='go' if self.go_pseudocode is not None else 'machine',
            go_pseudocode=None if self.go_pseudocode is None else self.go_pseudocode.to_dict(),
            evidence=self.evidence,usage=self.usage,
            counts=dict(functions=len(self.functions),instructions=sum(len(r['ir'].instructions) for r in self.functions),
                supported_instructions=sum(i.supported for r in self.functions for i in r['ir'].instructions),
                ir_complete_functions=sum(r['ir'].status.complete for r in self.functions),
                dataflow_complete_functions=sum(r['dataflow'] is not None and r['dataflow'].status.complete for r in self.functions),
                converged_functions=sum(r['dataflow'] is not None and r['dataflow'].status.convergence is True for r in self.functions)))
