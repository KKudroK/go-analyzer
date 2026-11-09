"""Bounded graph evidence with independent processing and resolution status."""
from dataclasses import asdict, dataclass, field


@dataclass(frozen=True)
class GraphLimits:
    max_detail_instructions: int = 1_000_000
    max_blocks: int = 100_000
    max_edges: int = 200_000
    max_calls: int = 100_000
    max_observations: int = 100_000

    def __post_init__(self):
        for name, f in self.__dataclass_fields__.items():
            value = getattr(self, name)
            ceiling = 2_000_000 if name == 'max_detail_instructions' else f.default * 16
            if type(value) is not int or not 1 <= value <= ceiling:
                raise ValueError(f'{name} must be 1..{ceiling}')


class GraphLimitExceeded(Exception):
    def __init__(self, reason, *, event=None):
        super().__init__(reason)
        self.event = event


@dataclass
class GraphBudget:
    limits: GraphLimits = field(default_factory=GraphLimits)
    used: dict = field(default_factory=dict)
    stops: list = field(default_factory=list)
    metered_kinds: frozenset = field(default_factory=frozenset)
    events: list = field(default_factory=list)
    _functions: dict = field(default_factory=dict, init=False, repr=False)
    _event_keys: set = field(default_factory=set, init=False, repr=False)

    def __post_init__(self):
        self.metered_kinds = frozenset(self.metered_kinds)
        if not self.metered_kinds <= {'blocks', 'edges'}:
            raise ValueError('only CFG blocks and edges may be metered')

    def _reject(self, kind, *, used, limit, scope, identity):
        reason = kind + '_limit'
        event = dict(stage='cfg' if kind in ('blocks', 'edges') else 'control_flow',
                     scope=scope, identity=list(identity) if identity is not None else None,
                     kind=kind, used=used, requested=1, limit=limit, reason=reason)
        key = (kind, scope, identity, used, limit)
        if key not in self._event_keys:
            self._event_keys.add(key)
            self.events.append(event)
        if reason not in self.stops:
            self.stops.append(reason)
        raise GraphLimitExceeded(reason, event=event)

    def take(self, kind, *, identity=None):
        limit = getattr(self.limits, 'max_' + kind)
        if kind not in self.metered_kinds and self.used.get(kind, 0) >= limit:
            self._reject(kind, used=self.used.get(kind, 0), limit=limit, scope='global', identity=identity)
        self.used[kind] = self.used.get(kind, 0) + 1

    def for_function(self, identity, *, instruction_count):
        if type(instruction_count) is not int or instruction_count < 0:
            raise ValueError('invalid function instruction count')
        identity = tuple(identity)
        if identity not in self._functions:
            self._functions[identity] = FunctionGraphBudget(self, identity, instruction_count)
        account = self._functions[identity]
        if account.instruction_count != instruction_count:
            raise ValueError('function graph instruction count changed')
        return account

    def summary(self):
        return dict(used=dict(self.used), limits=asdict(self.limits), stops=list(self.stops),
                    metered_kinds=sorted(self.metered_kinds),
                    limit_semantics='metered kinds are reference thresholds; other kinds are hard limits',
                    events=list(self.events),
                    functions=[self._functions[k].summary() for k in sorted(self._functions)])


@dataclass
class FunctionGraphBudget:
    parent: GraphBudget
    identity: tuple
    instruction_count: int
    used: dict = field(default_factory=dict)
    events: list = field(default_factory=list)

    @property
    def limits(self):
        return dict(blocks=self.instruction_count, edges=2 * self.instruction_count)

    def take(self, kind):
        try:
            if kind in self.limits and self.used.get(kind, 0) >= self.limits[kind]:
                self.parent._reject(kind, used=self.used.get(kind, 0), limit=self.limits[kind],
                                    scope='function', identity=self.identity)
            self.parent.take(kind, identity=self.identity)
        except GraphLimitExceeded as exc:
            if exc.event not in self.events:
                self.events.append(exc.event)
            raise
        self.used[kind] = self.used.get(kind, 0) + 1

    def summary(self):
        return dict(identity=list(self.identity), instruction_count=self.instruction_count,
                    limits=self.limits, used=dict(self.used), events=list(self.events))


@dataclass
class StructuredInstruction:
    address: int
    size: int
    bytes_hex: str
    mnemonic: str
    op_str: str
    instruction_id: int
    groups: list
    operands: list
    registers_read: list | None
    registers_written: list | None
    flags: dict
    control: str
    target: int | None
    provenance: list
    annotation_index: int | None = None
    access_status: str = 'backend_reported'
    reason: str | None = None

    @property
    def end(self):
        return self.address + self.size

    def to_dict(self):
        return asdict(self)


@dataclass
class InstructionSet:
    instructions: list = field(default_factory=list)
    complete: bool = False
    issues: list = field(default_factory=list)


@dataclass
class BasicBlock:
    start: int
    end: int
    instructions: list
    terminator: str
    entry_reachable: bool = True

    def to_dict(self):
        return asdict(self)


@dataclass
class ControlEdge:
    source_block: int
    instruction: int
    kind: str
    target: int | None
    destination_block: int | None
    status: str
    reason: str | None = None
    condition: str | None = None

    def to_dict(self):
        return asdict(self)


@dataclass
class FunctionFlow:
    function: dict
    anchor_status: str
    instructions: list
    annotations: list
    code_evidence: dict
    module_address: int = 0
    blocks: list = field(default_factory=list)
    edges: list = field(default_factory=list)
    unreachable_instructions: list = field(default_factory=list)
    structured_complete: bool = False
    processing_complete: bool = False
    cfg_closed: bool = False
    issues: list = field(default_factory=list)
    budget_events: list = field(default_factory=list)
    unexplored_instructions: list = field(default_factory=list)
    unexplored_targets: list = field(default_factory=list)

    @property
    def key(self):
        return (self.module_address, self.function['index'])

    def to_dict(self):
        return dict(module_address=self.module_address, function=self.function,
                    anchor_status=self.anchor_status, instructions=[i.to_dict() for i in self.instructions],
                    annotations=self.annotations, code_evidence=self.code_evidence,
                    blocks=[b.to_dict() for b in self.blocks], edges=[e.to_dict() for e in self.edges],
                    unreachable_instructions=self.unreachable_instructions,
                    unexplored_instructions=self.unexplored_instructions,
                    unexplored_targets=self.unexplored_targets,budget_events=self.budget_events,
                    structured_complete=self.structured_complete, processing_complete=self.processing_complete,
                    cfg_closed=self.cfg_closed, issues=self.issues)


@dataclass
class CallSite:
    caller: list
    address: int
    kind: str
    form: str
    target: int | None
    expression: dict | None
    callee: dict | None
    target_kind: str | None
    target_offset: int | None
    boundary_status: str
    possible_continuation: int | None
    status: str
    reason: str | None = None

    def to_dict(self):
        return asdict(self)


@dataclass
class PCObservation:
    g_address: int
    goid: int | None
    state: str | None
    frame_index: int
    context_source: str
    tid: int | None
    raw_pc: int | None
    symbol_pc: int | None
    pc_kind: str | None
    sp: int | None
    meaning: str
    origin: dict
    function: list | None = None
    instruction: int | None = None
    block: int | None = None
    call_site: int | None = None
    status: str = 'unavailable'
    reason: str | None = None
    source_status: dict = field(default_factory=dict)

    def to_dict(self):
        return asdict(self)


@dataclass
class ControlFlowReport:
    profile: str
    process: dict
    backend: dict
    selectors: dict
    functions: list = field(default_factory=list)
    calls: list = field(default_factory=list)
    observations: list = field(default_factory=list)
    discovery: dict = field(default_factory=dict)
    sources: list = field(default_factory=list)
    goroutines: dict | None = None
    unmatched_selectors: list = field(default_factory=list)
    unprocessed_functions: list = field(default_factory=list)
    completion: dict = field(default_factory=dict)
    issues: list = field(default_factory=list)
    usage: dict = field(default_factory=dict)
    analysis_scope: object = None

    @property
    def complete(self):
        return (bool(self.functions) and not self.issues and not self.unmatched_selectors
                and not self.unprocessed_functions
                and all(self.completion.get(k) is True for k in ('source','processing','cfg_closed','call_targets'))
                and self.completion.get('observations') in ('complete','not_requested')
                and (self.analysis_scope is None or self.analysis_scope.complete))

    def to_dict(self):
        result = dict(kind='control_flow', layout_profile=self.profile, detected_go_version=None,
            profile_basis='explicit_user_selection', process=self.process, backend=self.backend,
            scope=dict(graph='entry_reachable_machine_code', execution_history=False,
                       register_access='backend_reported; not_dataflow', observations='recovered_frames_only',
                       call_targets='unique_function_owner; decoded_boundary_when_available',
                       original_elf_required=False, source_reconstruction=False),
            selectors=self.selectors, complete=self.complete, completion=self.completion,
            discovery=self.discovery, sources=self.sources, goroutines=self.goroutines,
            functions=[f.to_dict() for f in self.functions], calls=[c.to_dict() for c in self.calls],
            observations=[o.to_dict() for o in self.observations], unmatched_selectors=self.unmatched_selectors,
            unprocessed_functions=self.unprocessed_functions, issues=self.issues, usage=self.usage,
            counts=dict(functions=len(self.functions), instructions=sum(len(f.instructions) for f in self.functions),
                        blocks=sum(len(f.blocks) for f in self.functions), edges=sum(len(f.edges) for f in self.functions),
                        calls=len(self.calls), unresolved_calls=sum(c.status != 'resolved' for c in self.calls),
                        unresolved_edges=sum(e.status not in ('resolved','external_resolved')
                                             for f in self.functions for e in f.edges),
                        observations=len(self.observations)))

        if self.analysis_scope is not None:result['analysis_scope']=self.analysis_scope.to_dict()
        return result
