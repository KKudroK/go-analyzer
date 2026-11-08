"""Typed calling conventions and evidence are scoped to an exact function/session."""
from dataclasses import asdict,dataclass,field

@dataclass(frozen=True)
class ABIType:
    kind: str
    size: int
    alignment: int
    type_address: int | None = None
    target_type: int | None = None
    fields: tuple = ()  # (offset, field name, ABIType)
    element: object = None
    length: int | None = None
    def to_dict(self):return asdict(self)

@dataclass(frozen=True)
class Signature:
    inputs: tuple
    outputs: tuple
    receiver: ABIType | None = None
    variadic: bool = False
    hidden: tuple = ()
    def to_dict(self):return asdict(self)

@dataclass
class CallLayout:
    abi: str
    arguments: list = field(default_factory=list)
    results: list = field(default_factory=list)
    stack_size: int = 0
    spills_initialized: bool = False
    complete: bool = False
    issues: list = field(default_factory=list)
    def to_dict(self):
        return dict(**asdict(self),stack_origin='caller_pre_call_rsp',callee_entry_bias=8,
                    return_pc_slot='callee_entry_rsp',normal_return_preserves=['rsp','rbp','r14'],
                    integer_registers=['rax','rbx','rcx','rdi','rsi','r8','r9','r10','r11'],
                    float_registers=['xmm'+str(i) for i in range(15)],xmm15_at_return='zero',
                    r15='scratch_or_dynamic_link_got; not_assumed_preserved')

@dataclass
class SignatureEvidence:
    identity: tuple
    entry_pc: int
    status: str = 'unavailable'
    signature: Signature | None = None
    abi: str = 'unknown'
    evidence: list = field(default_factory=list)
    issues: list = field(default_factory=list)
    layout: CallLayout | None = None
    def to_dict(self):
        return dict(identity=list(self.identity),entry_pc=self.entry_pc,status=self.status,abi=self.abi,
            signature=None if self.signature is None else self.signature.to_dict(),evidence=self.evidence,issues=self.issues,
            layout=None if self.layout is None else self.layout.to_dict())

@dataclass
class SignatureIndex:
    session_token: str
    records: dict = field(default_factory=dict)
    issues: list = field(default_factory=list)
    bindings: list = field(default_factory=list)
    def to_dict(self):return dict(session_token=self.session_token,records=[v.to_dict() for v in self.records.values()],issues=self.issues,bindings=self.bindings)
