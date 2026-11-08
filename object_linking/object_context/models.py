"""Allocation identity, typed memory views and pointer evidence are distinct."""
from dataclasses import asdict, dataclass, field


@dataclass(frozen=True)
class ObjectLimits:
    max_depth: int = 8
    max_views: int = 10000
    max_edges: int = 50000
    max_members: int = 100000
    max_elements: int = 1024
    max_value_bytes: int = 4096
    max_total_value_bytes: int = 16 * 1024 * 1024
    max_map_directory_entries: int = 4096
    max_map_groups: int = 4096
    max_roots: int = 20000
    max_root_words: int = 262144
    max_root_program_bytes: int = 1048576
    max_root_matches: int = 100000

    def __post_init__(self):
        for name, f in self.__dataclass_fields__.items():
            ceiling = {'max_depth': 32, 'max_elements': 65536}.get(name, f.default * 16)
            if type(getattr(self, name)) is not int or not 1 <= getattr(self, name) <= ceiling:
                raise ValueError(name + ' outside bounded range')


class ObjectLimit(Exception):
    pass


@dataclass
class ObjectWork:
    limits: ObjectLimits = field(default_factory=ObjectLimits)
    used: dict = field(default_factory=dict)
    stops: list = field(default_factory=list)

    def take(self, kind, count=1):
        if count < 0 or self.used.get(kind, 0) + count > getattr(self.limits, 'max_' + kind):
            reason = kind + '_limit'
            if reason not in self.stops:
                self.stops.append(reason)
            raise ObjectLimit(reason)
        self.used[kind] = self.used.get(kind, 0) + count

    def summary(self):
        return dict(limits=asdict(self.limits), used=dict(self.used), stops=list(self.stops))


@dataclass(frozen=True)
class TypedView:
    address: int
    type_address: int
    extent: int
    type_basis: str

    @property
    def key(self):
        return f'{self.address:x}:{self.type_address:x}:{self.extent:x}'


@dataclass
class ValueRecord:
    view: TypedView
    kind: str | None = None
    type_name: str | None = None
    status: str = 'valid'
    value: object = None
    storage: dict = field(default_factory=dict)
    evidence: list = field(default_factory=list)
    children: list = field(default_factory=list)
    issues: list = field(default_factory=list)

    @property
    def id(self):
        return self.view.key

    def issue(self, code, status='partial', **details):
        self.issues.append(dict(code=code, **details))
        order = {'valid': 0, 'partial': 1, 'unsupported': 2, 'invalid': 3}
        if order[status] > order[self.status]:
            self.status = status

    def to_dict(self):
        return dict(id=self.id, **asdict(self))


@dataclass
class ReferenceEdge:
    source: str
    path: str
    source_address: int
    target_address: int
    target_type: int | None
    relationship: str
    basis: str
    target: str | None = None
    status: str = 'pending'
    reason: str | None = None

    def to_dict(self):
        return asdict(self)


@dataclass
class ContextReference:
    goroutine_address: int
    goid: int | None
    frame_index: int
    stack_address: int
    target_address: int
    frame: dict
    storage: dict
    target_views: list
    basis: str = 'address_match_only'
    variable_role: str = 'unknown'

    def to_dict(self):
        return asdict(self)


@dataclass
class ObjectContextReport:
    profile: str
    process: dict
    scope: dict = field(default_factory=dict)
    allocations: list = field(default_factory=list)
    views: list = field(default_factory=list)
    edges: list = field(default_factory=list)
    context_links: list = field(default_factory=list)
    upstream: dict = field(default_factory=dict)
    completion: dict = field(default_factory=dict)
    issues: list = field(default_factory=list)
    usage: dict = field(default_factory=dict)

    @property
    def complete(self):
        return bool(self.completion) and all(self.completion.values()) and not self.issues

    def to_dict(self):
        result = asdict(self)
        for name in ('views', 'edges', 'context_links'):
            result[name] = [v.to_dict() for v in getattr(self, name)]
        return dict(kind='object_context', detected_go_version=None,
                    profile_basis='explicit_user_selection', consistency='unproven',
                    complete=self.complete, **result,
                    counts=dict(allocations=len(self.allocations), views=len(self.views),
                                edges=len(self.edges), context_candidates=len(self.context_links)))
