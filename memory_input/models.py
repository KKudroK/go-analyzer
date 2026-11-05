"""Immutable input facts. Every address interval is [start, end)."""
from dataclasses import dataclass
from typing import Mapping


@dataclass(frozen=True)
class CapturedRange:
    start: int
    end: int
    file_offset: int
    flags: int


@dataclass(frozen=True)
class MemoryMapping:
    start: int
    end: int
    flags: int
    path: str
    selected: bool
    is_shared: bool
    is_file_backed: bool
    reason: str

    @property
    def readable(self):
        return bool(self.flags & 4)

    @property
    def writable(self):
        return bool(self.flags & 2)

    @property
    def executable(self):
        return bool(self.flags & 1)


@dataclass(frozen=True)
class MemoryGap:
    start: int
    end: int
    reason: str
    errno: int | None = None


@dataclass(frozen=True)
class MemoryFragment:
    address: int
    data: bytes
    file_offset: int


@dataclass(frozen=True)
class ReadResult:
    address: int
    size: int
    fragments: tuple[MemoryFragment, ...]
    gaps: tuple[MemoryGap, ...]

    @property
    def complete(self):
        return not self.gaps

    @property
    def status(self):
        return 'complete' if self.complete else ('partial' if self.fragments else 'unavailable')

    def to_dict(self):
        return {
            'address': self.address, 'size': self.size, 'status': self.status,
            'fragments': [dict(address=f.address, file_offset=f.file_offset,
                               size=len(f.data), hex=f.data.hex()) for f in self.fragments],
            'gaps': [dict(start=g.start, end=g.end, reason=g.reason, errno=g.errno)
                     for g in self.gaps],
        }


@dataclass(frozen=True)
class Note:
    owner: bytes
    kind: int
    data: bytes


@dataclass(frozen=True)
class ThreadContext:
    tid: int
    registers: Mapping[str, int]
    fp_registers: bytes | None
    xstate: bytes | None


@dataclass(frozen=True)
class FileMapping:
    start: int
    end: int
    file_offset: int
    path_bytes: bytes

    @property
    def path(self):
        # Manifest uses lossy UTF-8; keep path_bytes for exact forensic identity.
        return self.path_bytes.decode('utf-8', errors='replace')
