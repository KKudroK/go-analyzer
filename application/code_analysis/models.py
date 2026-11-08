"""Advanced analysis application reports; base contracts live in shared."""
from dataclasses import dataclass
from shared.analysis import AdvancedLimits,AdvancedBudget,AdvancedLimit,EvidenceStore,StageStatus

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
