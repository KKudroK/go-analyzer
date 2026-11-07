from dataclasses import dataclass,field
from code_analysis.models import StageStatus

@dataclass
class TaintReport:
    session_token: str
    revision: int
    policy: dict
    status: StageStatus = field(default_factory=StageStatus)
    findings: list = field(default_factory=list)
    bindings: list = field(default_factory=list)
    unresolved: list = field(default_factory=list)
    sanitizers: list = field(default_factory=list)
    witness_nodes: list = field(default_factory=list)
    facts: list = field(default_factory=list)
    boundaries: list = field(default_factory=list)
    def to_dict(self):
        return dict(session_token=self.session_token,revision=self.revision,status=self.status.to_dict(),
            semantics='explicit_flow_path_insensitive_context_matched_calls',execution_history=False,
            global_safety_claim=False,snapshot_values_used=False,implicit_flow=False,policy_basis='explicit_user_assumptions',
            policy=self.policy,findings=self.findings,bindings=self.bindings,unresolved=self.unresolved,
            sanitizers=self.sanitizers,witness_nodes=self.witness_nodes,facts=self.facts,boundaries=self.boundaries)

@dataclass
class Binding:
    rule: dict
    identity: tuple
    pc: int | None
    nodes: list
    state: dict
    signature_identity: tuple
    memory: tuple | None = None
    event: dict = field(default_factory=dict)
    def to_dict(self):return dict(rule=self.rule['id'],identity=list(self.identity),pc=self.pc,point=self.rule['point'],
        nodes=[list(n) for n in self.nodes],location=self.rule['location'],memory=self.memory,
        signature_identity=list(self.signature_identity))
