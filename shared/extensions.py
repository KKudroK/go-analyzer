"""Contracts for future semantic extraction and external evidence correlation.

No implementation is registered by declaring these protocols. Observed memory,
static conclusions, and supplied hints remain separate evidence kinds.
"""
from dataclasses import dataclass, field
from typing import Literal, Mapping, Protocol, Sequence
from memory_input import ReadResult

ArtifactStatus = Literal['complete', 'partial', 'unavailable', 'not_requested', 'not_implemented', 'error']
EvidenceKind = Literal['memory_observed', 'static_derived', 'user_hint', 'external_observed']


class MemoryReader(Protocol):
    def read_partial(self, address: int, size: int) -> ReadResult: ...


@dataclass(frozen=True)
class EvidenceLocation:
    virtual_address: int | None
    size: int
    core_fragments: tuple[Mapping, ...] = ()
    object_offset: int | None = None
    missing_ranges: tuple[Mapping, ...] = ()


@dataclass(frozen=True)
class ArtifactRecord:
    id: str
    category: str
    value: object
    evidence_kind: EvidenceKind
    locations: tuple[EvidenceLocation, ...] = ()
    evidence_ids: tuple[str, ...] = ()
    status: ArtifactStatus = 'partial'


@dataclass(frozen=True)
class ArtifactBatch:
    status: ArtifactStatus
    records: tuple[ArtifactRecord, ...] = ()
    issues: tuple[str, ...] = ()


class ArtifactExtractor(Protocol):
    name: str
    def extract(self, memory: MemoryReader, context: Mapping) -> ArtifactBatch: ...


class EvidenceCorrelator(Protocol):
    name: str
    def correlate(self, artifacts: Sequence[ArtifactRecord], external_evidence: Mapping) -> ArtifactBatch: ...
