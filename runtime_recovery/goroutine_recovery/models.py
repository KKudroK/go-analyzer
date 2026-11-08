from dataclasses import dataclass,field,asdict

@dataclass
class ExecutionContext:
    status: str
    source: str = 'none'
    raw_pc: int | None = None
    sp: int | None = None
    bp: int | None = None
    pc_kind: str | None = None
    tid: int | None = None
    reason: str | None = None
    evidence: dict = field(default_factory=dict)
    unwind_status: str = 'not_requested'
    stop_reason: str | None = None
    def to_dict(self):return asdict(self)

@dataclass
class GoroutineRecord:
    address: int
    status: str
    fields: dict
    evidence: dict
    state: str | None = None
    state_value: int | None = None
    goid: int | None = None
    active: bool = False
    stack_lo: int | None = None
    stack_hi: int | None = None
    stack_captured: bool | None = None
    issues: list = field(default_factory=list)
    context: ExecutionContext | None = None
    frames: list = field(default_factory=list)
    consistency: str = 'unproven'
    def to_dict(self):return asdict(self)

@dataclass
class FrameRecord:
    index: int
    raw_pc: int
    symbol_pc: int
    pc_kind: str
    sp: int
    function: dict | None
    source: dict = field(default_factory=dict)
    status: str = 'partial'
    return_slot: int | None = None
    return_pc: int | None = None
    frame_end: int | None = None
    evidence: dict = field(default_factory=dict)
    inline: dict = field(default_factory=dict)
    def to_dict(self):return asdict(self)

@dataclass
class GoroutineReport:
    profile: str
    process: dict
    candidates: list = field(default_factory=list)
    goroutines: list = field(default_factory=list)
    issues: list = field(default_factory=list)
    scope: dict = field(default_factory=dict)
    discovery_complete: bool = False
    enumeration_complete: bool = False
    context_complete: bool = False
    unwind_complete: bool | None = None
    usage: dict = field(default_factory=dict)
    @property
    def complete(self):return self.discovery_complete and self.enumeration_complete and self.context_complete and self.unwind_complete is not False
    def to_dict(self):
        return dict(kind='goroutines',layout_profile=self.profile,detected_go_version=None,profile_basis='explicit_user_selection',
                    consistency='unproven',complete=self.complete,**asdict(self),
                    counts=dict(records=len(self.goroutines),active=sum(g.active for g in self.goroutines),frames=sum(len(g.frames) for g in self.goroutines)))
