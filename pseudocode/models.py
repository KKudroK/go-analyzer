from dataclasses import dataclass,field
from code_analysis.models import StageStatus

@dataclass
class PseudocodeReport:
    session_token: str
    revision: int
    functions: list = field(default_factory=list)
    status: StageStatus = field(default_factory=StageStatus)
    def to_dict(self):
        return dict(session_token=self.session_token,revision=self.revision,status=self.status.to_dict(),functions=self.functions,
                    language='fixed_width_machine_pseudocode',source_reconstruction=False,generated_names=True,
                    execution_history=False,snapshot_values_used=False)
