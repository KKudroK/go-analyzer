"""Shared work accounting and versioned runtime evidence."""
from dataclasses import dataclass, field, asdict
from types import MappingProxyType

def freeze(value):
    if isinstance(value,dict): return MappingProxyType({k:freeze(v) for k,v in value.items()})
    if isinstance(value,list): return tuple(freeze(v) for v in value)
    return value

@dataclass(frozen=True)
class RuntimeProfile:
    id: str
    architecture: str
    pointer_size: int
    page_size: int
    structs: object
    constants: object
    evidence: object

@dataclass(frozen=True)
class RuntimeLimits:
    max_scan_bytes: int = 256*1024*1024
    max_read_bytes: int = 256*1024*1024
    max_candidates: int = 1024
    max_goroutines: int = 100000
    max_spans: int = 100000
    max_slots: int = 250000
    max_frames_per_g: int = 256
    max_frames: int = 100000
    preview_bytes: int = 64
    max_preview_bytes: int = 16*1024*1024

    def __post_init__(self):
        for name,f in self.__dataclass_fields__.items():
            value=getattr(self,name);ceiling=4096 if name=='preview_bytes' else f.default*16
            if type(value) is not int or not (0 if name=='preview_bytes' else 1)<=value<=ceiling:
                raise ValueError(f'{name} outside bounded range')

class BudgetExceeded(Exception):
    def __init__(self,kind):
        self.kind=kind
        super().__init__(kind+'_limit')

@dataclass
class RuntimeBudget:
    limits: RuntimeLimits = field(default_factory=RuntimeLimits)
    used: dict = field(default_factory=dict)
    stops: list = field(default_factory=list)
    metered_kinds: frozenset = field(default_factory=frozenset)

    def __post_init__(self):
        self.metered_kinds=frozenset(self.metered_kinds)
        if not self.metered_kinds <= {'read_bytes','scan_bytes'}:
            raise ValueError('only cumulative input I/O may be metered without a stop')

    def take(self,kind,count=1):
        if type(count) is not int or count<0: raise ValueError('negative work')
        limit=getattr(self.limits,'max_'+kind)
        if kind not in self.metered_kinds and self.used.get(kind,0)+count>limit:
            reason=kind+'_limit'
            if reason not in self.stops:self.stops.append(reason)
            raise BudgetExceeded(kind)
        self.used[kind]=self.used.get(kind,0)+count

    def summary(self):
        return dict(used=dict(self.used),limits=asdict(self.limits),stops=list(self.stops),
                    metered_kinds=sorted(self.metered_kinds))

@dataclass
class SliceCandidate:
    address: int
    data: int | None
    length: int | None
    capacity: int | None
    status: str = 'candidate'
    issues: list = field(default_factory=list)
    records: list = field(default_factory=list)
    evidence: dict = field(default_factory=dict)
    enumeration_complete: bool = False

    def to_dict(self):
        out=asdict(self);out['records']=[r.to_dict() if hasattr(r,'to_dict') else r for r in self.records]
        return out
