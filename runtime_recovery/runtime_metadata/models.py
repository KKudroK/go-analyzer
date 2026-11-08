"""Bounded, evidence-bearing metadata results; counts are not a process type census."""
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Limits:
    max_functions: int = 100_000
    max_types: int = 10_000
    max_members: int = 4096
    max_name_bytes: int = 65536
    max_read_bytes: int = 64 * 1024 * 1024
    max_pc_steps: int = 65536
    max_pc_stream_bytes: int = 1024 * 1024
    max_pc_intervals: int = 1_000_000
    max_inline_records: int = 65536
    max_inline_depth: int = 64

    def __post_init__(self):
        ceilings = dict(max_functions=1_000_000, max_types=100_000, max_members=65536,
                        max_name_bytes=4*1024*1024, max_read_bytes=256*1024*1024,
                        max_pc_steps=1_000_000, max_pc_stream_bytes=16*1024*1024,
                        max_pc_intervals=2_000_000, max_inline_records=1_000_000, max_inline_depth=1024)
        for name, ceiling in ceilings.items():
            value = getattr(self, name)
            if type(value) is not int or not 1 <= value <= ceiling:
                raise ValueError(f'{name} must be 1..{ceiling}')


@dataclass
class RecoveryReport:
    kind: str
    module_address: int
    expected_count: int | None
    records: list
    issues: list
    source_status: str
    read_bytes: int = 0
    roots: list | None = None

    @property
    def complete(self):
        return (self.source_status == 'valid' and not self.issues
                and all(r['status'] == 'valid' for r in self.records)
                and all(r['status'] == 'valid' for r in self.roots or []))

    def to_dict(self):
        return dict(layout_profile='go1.26-linux-amd64', detected_go_version=None,
                    scope='static_metadata; no_active_module_proof_or_runtime_values',
                    validation_scope=('ftab,_func,names,code_ranges,auxiliary_offsets; PC_value_streams_not_decoded'
                        if self.kind == 'functions' else
                        'abi.Type,names,kind_relationships; uncommon_methods,typemap,reflectOffs_not_decoded'),
                    **asdict(self), complete=self.complete,
                    valid_count=sum(r['status'] == 'valid' for r in self.records),
                    partial_count=sum(r['status'] == 'partial' for r in self.records),
                    invalid_count=sum(r['status'] == 'invalid' for r in self.records))
