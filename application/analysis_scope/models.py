"""Metadata identities and scope evidence, independent of instruction backends."""
from dataclasses import dataclass, field, asdict


@dataclass
class CatalogEntry:
    module_address: int
    function: dict
    source_paths: list = field(default_factory=list)
    source_complete: bool = False
    entry_source: dict = field(default_factory=dict)

    @property
    def key(self):
        return (self.module_address, self.function['index'])

    def to_dict(self):
        return dict(identity=list(self.key), function={k:self.function.get(k) for k in
                    ('index','name','entry_pc','code_ranges','status','issues')},
                    source_paths=self.source_paths, source_complete=self.source_complete,
                    entry_source=self.entry_source)


@dataclass
class FunctionCatalog:
    process: dict
    modules: list = field(default_factory=list)
    function_reports: list = field(default_factory=list)
    pc_reports: dict = field(default_factory=dict)
    entries: dict = field(default_factory=dict)
    image_evidence: list = field(default_factory=list)
    discovery: dict = field(default_factory=dict)
    issues: list = field(default_factory=list)
    ambiguous: set = field(default_factory=set)

    @property
    def complete(self):
        return (bool(self.entries) and not self.issues and self.discovery.get('scan_complete',False)
                and len(self.function_reports)==len(self.modules)
                and len(self.pc_reports)==len(self.modules)
                and all(r.complete for r in self.function_reports)
                and all(r.complete for r in self.pc_reports.values()))

    def to_dict(self):
        return dict(process=self.process,complete=self.complete,discovery=self.discovery,
                    entries=[e.to_dict() for e in self.entries.values()],
                    image_evidence=self.image_evidence,issues=self.issues)


@dataclass(frozen=True)
class ScopeLimits:
    max_selected_functions: int = 10000
    max_expansion_calls: int = 100000
    max_buildinfo_scan_bytes: int = 64*1024*1024
    max_buildinfo_blob_bytes: int = 1024*1024
    max_buildinfo_candidates: int = 64
    max_parsed_records: int = 16384

    def __post_init__(self):
        for name,f in self.__dataclass_fields__.items():
            cap={'max_selected_functions':100000,'max_expansion_calls':1000000}.get(name,f.default*16)
            value=getattr(self,name)
            if type(value) is not int or not 1<=value<=cap:
                raise ValueError(f'{name} must be 1..{cap}')


class ScopeLimitExceeded(Exception):
    pass


@dataclass
class ScopeBudget:
    limits: ScopeLimits = field(default_factory=ScopeLimits)
    used: dict = field(default_factory=dict)
    stops: list = field(default_factory=list)

    def take(self,kind,count=1):
        if type(count) is not int or count<0:raise ValueError('invalid work count')
        if self.used.get(kind,0)+count>getattr(self.limits,'max_'+kind):
            reason=kind+'_limit'
            if reason not in self.stops:self.stops.append(reason)
            raise ScopeLimitExceeded(reason)
        self.used[kind]=self.used.get(kind,0)+count

    def summary(self):
        return dict(used=dict(self.used),limits=asdict(self.limits),stops=list(self.stops))


@dataclass
class BuildInfoReport:
    candidates: list = field(default_factory=list)
    issues: list = field(default_factory=list)
    ambiguous_modules: list = field(default_factory=list)
    version_conflicts: list = field(default_factory=list)
    scan_complete: bool = False
    supported_versions: list = field(default_factory=list)

    def for_module(self,address):
        found=[c for c in self.candidates if c.get('status')=='valid' and address in c.get('modules',[])]
        return found[0] if len(found)==1 and address not in self.ambiguous_modules else None

    def to_dict(self):
        return asdict(self)


@dataclass
class ClassificationRecord:
    identity: list
    category: str
    confidence: str
    package: str | None
    package_candidates: list = field(default_factory=list)
    source_paths: list = field(default_factory=list)
    evidence: list = field(default_factory=list)
    conflicts: list = field(default_factory=list)
    issues: list = field(default_factory=list)
    dependency: dict | None = None

    def to_dict(self):
        return asdict(self)


CATEGORIES=('runtime','stdlib','external','application','unknown')


@dataclass(frozen=True)
class ScopeRequest:
    categories: tuple = ()
    package_prefixes: tuple = ()
    source_prefixes: tuple = ()
    function_names: tuple = ()
    function_addresses: tuple = ()
    exclude_categories: tuple = ()
    exclude_package_prefixes: tuple = ()
    application_roots: tuple = ()
    application_packages: tuple = ()
    observed_frames: bool = False
    goids: tuple = ()
    unknown_policy: str = 'keep'
    callee_depth: int = 0

    def __post_init__(self):
        for name in ('categories','package_prefixes','source_prefixes','function_names','function_addresses',
                     'exclude_categories','exclude_package_prefixes','application_roots','application_packages','goids'):
            values=tuple(dict.fromkeys(getattr(self,name)))
            object.__setattr__(self,name,values)
            if name in ('function_addresses','goids'):
                if any(type(v) is not int or not 0<=v<1<<64 for v in values):raise ValueError('invalid '+name)
            elif any(not isinstance(v,str) or not v for v in values):raise ValueError('invalid '+name)
        if any(v not in CATEGORIES for v in self.categories+self.exclude_categories):raise ValueError('invalid category')
        if self.unknown_policy not in ('keep','exclude'):raise ValueError('invalid unknown policy')
        if type(self.callee_depth) is not int or not 0<=self.callee_depth<=32:raise ValueError('callee depth must be 0..32')
        if self.goids:object.__setattr__(self,'observed_frames',True)


@dataclass
class ScopeSelection:
    selected: dict = field(default_factory=dict)
    excluded: dict = field(default_factory=dict)
    uncertain: dict = field(default_factory=dict)
    unmatched: list = field(default_factory=list)
    unprocessed: list = field(default_factory=list)
    boundary_calls: list = field(default_factory=list)
    observed: dict = field(default_factory=dict)
    issues: list = field(default_factory=list)
    expansion_complete: bool | None = None

    @property
    def complete(self):
        return (bool(self.selected) and not self.uncertain and not self.unmatched and not self.unprocessed
                and not self.issues and self.observed.get('source_complete',True)
                and self.expansion_complete is not False)

    def to_dict(self):
        return dict(selected_functions=list(self.selected.values()),excluded_functions=list(self.excluded.values()),
                    uncertain_functions=list(self.uncertain.values()),unmatched_selectors=self.unmatched,
                    unprocessed_functions=self.unprocessed,scope_boundary_calls=self.boundary_calls,
                    observed=self.observed,issues=self.issues,complete=self.complete,
                    expansion_complete=self.expansion_complete)


@dataclass
class ScopeReport:
    profile: str
    catalog: FunctionCatalog
    build_info: BuildInfoReport
    classifications: list
    selection: ScopeSelection
    request: ScopeRequest
    usage: dict = field(default_factory=dict)
    goroutines: object = None

    @property
    def complete(self):
        return (self.catalog.complete and self.selection.complete and not self.build_info.version_conflicts
                and not self.build_info.issues)

    def to_dict(self):
        from collections import Counter
        from .packages import inventory
        counts=Counter(r.category for r in self.classifications)
        return dict(kind='analysis_scope',layout_profile=self.profile,complete=self.complete,
            completion=dict(metadata=self.catalog.complete,classification_processing=True,
                classification_coverage=not counts['unknown'],selection=self.selection.complete,
                call_expansion=self.selection.expansion_complete),catalog=self.catalog.to_dict(),
            classifications=[r.to_dict() for r in self.classifications],classification_summary=dict(counts),
            build_info=self.build_info.to_dict(),policy=dict(request=asdict(self.request),
                inventory={k:v for k,v in inventory().items() if k!='packages'},
                source_prefix='source_contribution_not_ownership',unknown_is_not_nonmatch=True,
                outgoing_calls_of_undecoded_functions='not_analyzed',execution_history=False),
            usage=self.usage,selection=self.selection.to_dict())
