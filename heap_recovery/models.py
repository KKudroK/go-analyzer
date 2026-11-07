from dataclasses import dataclass,field,asdict

@dataclass
class SpanRecord:
    address: int
    status: str
    fields: dict
    evidence: dict
    state: str | None = None
    start: int | None = None
    end: int | None = None
    captured: bool | None = None
    issues: list = field(default_factory=list)
    allocation_status: str = 'not_requested'
    allocation_evidence: dict = field(default_factory=dict)
    def to_dict(self):return asdict(self)

@dataclass
class AllocationSlot:
    span_address: int
    index: int
    allocation_base: int
    allocation_size: int
    occupancy: str
    occupancy_basis: str
    initialization: str
    sweep_state: str
    consistency: str = 'unproven'
    object_kind: str = 'allocation_slot'
    logical_size: int | None = None
    payload_base: int | None = None
    payload_size: int | None = None
    type_address: int | None = None
    type_name: str | None = None
    type_basis: str | None = None
    type_evidence: dict = field(default_factory=dict)
    captured: bool | None = None
    payload_status: str = 'not_requested'
    preview: dict | None = None
    issues: list = field(default_factory=list)
    def to_dict(self):return asdict(self)

@dataclass
class ReferenceCandidate:
    goroutine_address: int
    goid: int
    frame_index: int
    stack_address: int
    target_address: int
    span_address: int
    slot_base: int
    interior_offset: int
    pointer_basis: str = 'address_match_only'
    def to_dict(self):return asdict(self)

@dataclass
class HeapReport:
    profile: str
    process: dict
    candidates: list = field(default_factory=list)
    spans: list = field(default_factory=list)
    slots: list = field(default_factory=list)
    issues: list = field(default_factory=list)
    scope: dict = field(default_factory=dict)
    mheap: dict = field(default_factory=dict)
    discovery_complete: bool = False
    enumeration_complete: bool = False
    allocation_complete: bool = False
    payload_complete: bool | None = None
    references_complete: bool | None = None
    pointer_candidates: list = field(default_factory=list)
    usage: dict = field(default_factory=dict)
    @property
    def complete(self):
        return self.discovery_complete and self.enumeration_complete and self.allocation_complete and self.payload_complete is not False and self.references_complete is not False
    def to_dict(self):
        return dict(kind='heap',layout_profile=self.profile,detected_go_version=None,profile_basis='explicit_user_selection',
                    consistency='unproven',complete=self.complete,**asdict(self),counts=dict(
                    spans=len(self.spans),slots=len(self.slots),occupied=sum(s.occupancy=='occupied' for s in self.slots),
                    free=sum(s.occupancy=='free' for s in self.slots),unknown=sum(s.occupancy=='unknown' for s in self.slots),
                    typed=sum(s.type_address is not None for s in self.slots),references=len(self.pointer_candidates)))
