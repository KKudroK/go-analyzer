"""Bounded code evidence; decoding is not proof of execution."""
from dataclasses import asdict, dataclass, field


@dataclass(frozen=True)
class CodeLimits:
    max_code_bytes_per_function: int = 1024 * 1024
    max_code_bytes: int = 64 * 1024 * 1024
    max_instructions_per_function: int = 100_000
    max_instructions: int = 1_000_000

    def __post_init__(self):
        ceilings = (16*1024*1024, 256*1024*1024, 1_000_000, 2_000_000)
        for (name, value), ceiling in zip(vars(self).items(), ceilings):
            if type(value) is not int or not 1 <= value <= ceiling:
                raise ValueError(f'{name} must be 1..{ceiling}')


@dataclass
class CodeBudget:
    limits: CodeLimits = field(default_factory=CodeLimits)
    read_bytes: int = 0
    instructions: int = 0


@dataclass
class CodeBytes:
    function: dict
    requested_bytes: int = 0
    read_bytes: int = 0
    fragments: list = field(default_factory=list)
    gaps: list = field(default_factory=list)
    unprocessed: list = field(default_factory=list)
    issues: list = field(default_factory=list)
    anchor_status: str = 'rejected'

    @property
    def captured_bytes(self):
        return sum(len(f.data) for f in self.fragments)

    @property
    def extraction_complete(self):
        return self.requested_bytes > 0 and not self.issues and not self.gaps and not self.unprocessed

    def to_dict(self, *, include_bytes=True):
        return dict(function={k:self.function.get(k) for k in
                    ('index','name','entry_pc','func_address','code_ranges','status','issues')},
                    anchor_status=self.anchor_status, requested_bytes=self.requested_bytes,
                    read_bytes=self.read_bytes, captured_bytes=self.captured_bytes,
                    extraction_complete=self.extraction_complete,
                    fragments=[dict(index=i,address=f.address,size=len(f.data),file_offset=f.file_offset,
                                    **({'bytes_hex':f.data.hex()} if include_bytes else {}))
                               for i,f in enumerate(self.fragments)],
                    gaps=[asdict(g) for g in self.gaps], unprocessed=self.unprocessed, issues=self.issues)


@dataclass
class DecodedCode:
    instructions: list = field(default_factory=list)
    undecoded: list = field(default_factory=list)
    decoded_bytes: int = 0
    decode_complete: bool = False
    reason: str | None = None
    traversal: dict | None = None

    def to_dict(self):
        # Explicit serialization avoids recursively copying every annotation.
        return dict(instructions=self.instructions, undecoded=self.undecoded,
                    decoded_bytes=self.decoded_bytes, decode_complete=self.decode_complete,
                    reason=self.reason, **({'traversal': self.traversal} if self.traversal is not None else {}))


@dataclass
class FunctionCode:
    code: CodeBytes
    decoded: DecodedCode
    annotations: list = field(default_factory=list)
    annotation_complete: bool = False
    pc_metadata: dict = field(default_factory=dict)

    @property
    def complete(self):
        return (self.code.extraction_complete and self.decoded.decode_complete
                and self.annotation_complete and self.code.anchor_status == 'consistent'
                and self.code.function.get('status') == 'valid')

    def to_dict(self):
        return dict(**self.code.to_dict(include_bytes=False), **self.decoded.to_dict(),
                    annotations=self.annotations, annotation_complete=self.annotation_complete,
                    pc_metadata=self.pc_metadata, complete=self.complete)


@dataclass
class CodeRecoveryReport:
    module_address: int
    process: dict
    backend: dict
    source_complete: bool
    functions: list = field(default_factory=list)
    unmatched_selectors: list = field(default_factory=list)
    issues: list = field(default_factory=list)
    usage: dict = field(default_factory=dict)

    @property
    def complete(self):
        return (bool(self.functions) and self.source_complete and not self.issues
                and not self.unmatched_selectors and all(f.complete for f in self.functions))

    def to_dict(self):
        return dict(layout_profile='go1.26-linux-amd64', detected_go_version=None,
                    scope='captured_bytes_and_linear_disassembly; not_execution_or_source_reconstruction',
                    module_address=self.module_address, process=self.process, backend=self.backend,
                    complete=self.complete, source_complete=self.source_complete,
                    selected_count=len(self.functions), complete_count=sum(f.complete for f in self.functions),
                    functions=[f.to_dict() for f in self.functions],
                    unmatched_selectors=self.unmatched_selectors, issues=self.issues, usage=self.usage)
