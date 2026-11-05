"""Recovery evidence; a valid candidate is not yet a confirmed active module."""
from dataclasses import asdict, dataclass

from memory_input import MemoryGap, ReadResult

LAYOUT_PROFILE = 'go1.26-linux-amd64'
MAGIC_FAMILY = 'go1.20+'


@dataclass(frozen=True)
class PCHeader:
    address: int
    magic: int
    pad1: int
    pad2: int
    min_lc: int
    ptr_size: int
    nfunc: int
    nfiles: int
    unused_word: int
    funcname_offset: int
    cu_offset: int
    filetab_offset: int
    pctab_offset: int
    pcln_offset: int

    @property
    def header_size(self):
        return 8 + 8 * self.ptr_size

    @property
    def table_offsets(self):
        return (('funcnametab', self.funcname_offset), ('cutab', self.cu_offset),
                ('filetab', self.filetab_offset), ('pctab', self.pctab_offset),
                ('pclntable', self.pcln_offset))


@dataclass(frozen=True)
class TableReference:
    name: str
    offset: int
    address: int
    checked_size: int
    range_basis: str
    mapped: bool
    captured: bool
    captured_bytes: int

    @property
    def coverage(self):
        if self.checked_size == 0:
            return 'empty'
        if not self.mapped:
            return 'unmapped'
        if self.captured:
            return 'captured'
        return 'partial' if self.captured_bytes else 'unavailable'

    def to_dict(self):
        return {**asdict(self), 'coverage': self.coverage}


@dataclass(frozen=True)
class HeaderCandidate:
    address: int
    status: str
    header_valid: bool
    header: PCHeader | None
    tables: tuple[TableReference, ...]
    issues: tuple[str, ...]
    read_result: ReadResult

    def to_dict(self):
        return {
            'address': self.address, 'status': self.status,
            'header_valid': self.header_valid,
            'layout_profile': LAYOUT_PROFILE, 'magic_family': MAGIC_FAMILY,
            'detected_go_version': None,
            'validation_scope': 'header_fields_and_reference_ranges; module ownership unconfirmed',
            'header': asdict(self.header) if self.header else None,
            'tables': [t.to_dict() for t in self.tables],
            'issues': list(self.issues), 'header_read': self.read_result.to_dict(),
        }


@dataclass(frozen=True)
class ScanResult:
    candidates: tuple[HeaderCandidate, ...]
    scan_complete: bool
    capture_complete: bool
    scan_bytes_read: int
    read_gaps: tuple[MemoryGap, ...]
    stopped_reason: str | None = None

    @property
    def valid_candidates(self):
        return tuple(c for c in self.candidates if c.status == 'valid')

    @property
    def rejected_count(self):
        return sum(c.status == 'invalid' for c in self.candidates)

    def to_dict(self, *, include_rejected=False):
        return {
            'layout_profile': LAYOUT_PROFILE, 'magic_family': MAGIC_FAMILY,
            'detected_go_version': None, 'scan_complete': self.scan_complete,
            'scan_scope': 'captured_ranges', 'capture_complete': self.capture_complete,
            'scan_bytes_read': self.scan_bytes_read,
            'candidate_count': len(self.candidates), 'valid_count': len(self.valid_candidates),
            'rejected_count': self.rejected_count,
            'unavailable_count': sum(c.status == 'unavailable' for c in self.candidates),
            'stopped_reason': self.stopped_reason,
            'read_gaps': [asdict(g) for g in self.read_gaps],
            'candidates': [c.to_dict() for c in self.candidates
                           if include_rejected or c.status != 'invalid'],
        }
