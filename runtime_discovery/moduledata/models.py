"""Decoded prefix values and bounded link-validation evidence."""
from dataclasses import asdict, dataclass

from memory_input import MemoryGap, ReadResult
from runtime_discovery.pcheader.models import HeaderCandidate, TableReference
from .layout import PREFIX_SIZE, PROFILE


@dataclass(frozen=True)
class ScalarValue:
    name: str
    offset: int
    value: int | None


@dataclass(frozen=True)
class SliceValue:
    name: str
    offset: int
    element_size: int
    alignment: int
    data: int | None
    length: int | None
    capacity: int | None

    @property
    def complete(self):
        return all(v is not None for v in (self.data, self.length, self.capacity))


@dataclass(frozen=True)
class ModuleData:
    address: int
    scalars: tuple[ScalarValue, ...]
    slices: tuple[SliceValue, ...]

    def scalar(self, name):
        return next(v.value for v in self.scalars if v.name == name)

    def slice(self, name):
        return next(v for v in self.slices if v.name == name)

    def to_dict(self):
        return dict(address=self.address, prefix_size=PREFIX_SIZE,
                    scalars={v.name: v.value for v in self.scalars},
                    slices={v.name: asdict(v) for v in self.slices})


@dataclass(frozen=True)
class Check:
    name: str
    status: str
    detail: str


@dataclass(frozen=True)
class FtabEndpoints:
    first_entryoff: int | None = None
    first_funcoff: int | None = None
    end_entryoff: int | None = None
    first_pc: int | None = None
    end_pc: int | None = None


@dataclass(frozen=True)
class TextSection:
    vaddr: int
    end: int
    baseaddr: int


@dataclass(frozen=True)
class ModuleCandidate:
    address: int
    status: str
    module: ModuleData
    prefix_read: ReadResult
    header: HeaderCandidate | None
    references: tuple[TableReference, ...]
    checks: tuple[Check, ...]
    endpoints: FtabEndpoints
    text_sections: tuple[TextSection, ...]
    read_gaps: tuple[MemoryGap, ...]

    def to_dict(self):
        return dict(address=self.address, status=self.status, layout_profile=PROFILE,
                    detected_go_version=None, recovery_scope='pcHeader_through_itablinks',
                    validation_scope='prefix_and_links_and_ftab_endpoints; active_membership_unconfirmed',
                    module=self.module.to_dict(), prefix_read=self.prefix_read.to_dict(),
                    pc_header=self.header.to_dict() if self.header else None,
                    references=[r.to_dict() for r in self.references],
                    checks=[asdict(c) for c in self.checks], endpoints=asdict(self.endpoints),
                    text_sections=[asdict(s) for s in self.text_sections],
                    read_gaps=[asdict(g) for g in self.read_gaps])


@dataclass(frozen=True)
class ModuleScan:
    candidates: tuple[ModuleCandidate, ...]
    headers: tuple[HeaderCandidate, ...]
    scan_complete: bool
    capture_complete: bool
    scan_bytes_read: int
    read_gaps: tuple[MemoryGap, ...]
    stopped_reason: str | None
    header_search_scope: str
    header_scan_complete: bool

    @property
    def valid_candidates(self):
        return tuple(c for c in self.candidates if c.status == 'valid')

    def to_dict(self, *, include_rejected=False):
        return dict(layout_profile=PROFILE, detected_go_version=None,
                    recovery_scope='pcHeader_through_itablinks',
                    scan_scope='captured_readable_writable_ranges',
                    header_search_scope=self.header_search_scope,
                    header_scan_complete=self.header_scan_complete,
                    scan_complete=self.scan_complete, capture_complete=self.capture_complete,
                    scan_bytes_read=self.scan_bytes_read, stopped_reason=self.stopped_reason,
                    candidate_count=len(self.candidates), valid_count=len(self.valid_candidates),
                    partial_count=sum(c.status == 'partial' for c in self.candidates),
                    unavailable_count=sum(c.status == 'unavailable' for c in self.candidates),
                    rejected_count=sum(c.status == 'invalid' for c in self.candidates),
                    pc_header_candidate_count=len(self.headers),
                    pc_header_valid_count=sum(h.status == 'valid' for h in self.headers),
                    pc_headers=[h.to_dict() for h in self.headers if include_rejected or h.status != 'invalid'],
                    read_gaps=[asdict(g) for g in self.read_gaps],
                    candidates=[c.to_dict() for c in self.candidates
                                if include_rejected or c.status != 'invalid'])
