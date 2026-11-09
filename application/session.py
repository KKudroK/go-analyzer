"""One live input, immutable configuration, lazy source caches and shared work."""
from dataclasses import dataclass,field
from uuid import uuid4
from runtime_recovery.runtime_metadata import Limits
from reconstruction.code_recovery import CodeLimits,CodeBudget
from reconstruction.control_flow.models import GraphLimits,GraphBudget
from application.analysis_scope.models import ScopeRequest,ScopeLimits,ScopeBudget
from shared.analysis import AdvancedLimits,AdvancedBudget,EvidenceStore
from shared.runtime_state.models import RuntimeLimits,RuntimeBudget
from runtime_recovery.session import check_target,PCIndex
from shared.runtime_state.reader import BudgetMemory

@dataclass(frozen=True)
class AnalysisSettings:
    module_addresses: tuple | None = None
    scope_request: ScopeRequest = field(default_factory=ScopeRequest)
    runtime_limits: RuntimeLimits = field(default_factory=RuntimeLimits)
    metadata_limits: Limits = field(default_factory=Limits)
    code_limits: CodeLimits = field(default_factory=CodeLimits)
    graph_limits: GraphLimits = field(default_factory=GraphLimits)
    scope_limits: ScopeLimits = field(default_factory=ScopeLimits)
    advanced_limits: AdvancedLimits = field(default_factory=AdvancedLimits)
    object_limits: object = None
    with_goroutines: bool = False
    with_objects: bool = False
    signature_hints_json: str | None = None
    taint_policy_json: str | None = None
    pseudocode_style: str = 'machine'
    allgs_address: int | None = None
    allspans_address: int | None = None
    mheap_address: int | None = None
    fallback: bool = False
    observe_cached_runtime: bool = False
    allocate_advanced_budget: bool = False
    meter_runtime_io: bool = False
    reserve_resource_objects: bool = False
    meter_graph_counts: bool | None = None
    def __post_init__(self):
        if self.pseudocode_style not in ('machine','go'):raise ValueError('invalid pseudocode style')
        if self.module_addresses is not None:
            addresses=tuple(dict.fromkeys(self.module_addresses));object.__setattr__(self,'module_addresses',addresses)
        else:addresses=()
        for a in addresses+tuple(v for v in (self.allgs_address,self.allspans_address,self.mheap_address) if v is not None):
            if type(a) is not int or not 0<=a<1<<64:raise ValueError('address outside 64-bit range')
        if self.signature_hints_json is not None:
            import json
            from reconstruction.call_context.signatures import validate_hints
            if not isinstance(self.signature_hints_json,str) or len(self.signature_hints_json.encode())>1024*1024:raise ValueError('signature file size limit')
            validate_hints(json.loads(self.signature_hints_json))
        if self.taint_policy_json is not None:
            import json
            from reconstruction.taint_analysis.policy import validate_policy
            if not isinstance(self.taint_policy_json,str) or len(self.taint_policy_json.encode())>1024*1024:raise ValueError('taint policy size limit')
            policy=json.loads(self.taint_policy_json);validate_policy(policy)
            object.__setattr__(self,'taint_policy_json',json.dumps(policy,sort_keys=True,separators=(',',':')))
        if type(self.allocate_advanced_budget) is not bool:raise ValueError('invalid advanced allocation flag')
        if self.meter_graph_counts is not None and type(self.meter_graph_counts) is not bool:
            raise ValueError('invalid graph metering flag')
        if type(self.meter_runtime_io) is not bool or type(self.reserve_resource_objects) is not bool:
            raise ValueError('invalid runtime recovery allocation flag')
        if type(self.observe_cached_runtime) is not bool:raise ValueError('invalid cached runtime observation flag')
        if type(self.with_objects) is not bool:raise ValueError('invalid object observation flag')
        if self.with_objects:object.__setattr__(self,'with_goroutines',True)
        if type(self.with_goroutines) is not bool or type(self.fallback) is not bool:raise ValueError('invalid session flag')

class AnalysisSession:
    def __init__(self,memory,*,profile,settings=None):
        if isinstance(memory,BudgetMemory):raise ValueError('session requires unwrapped input')
        check_target(memory,profile)
        if profile.id!='go1.26.0-linux-amd64':raise ValueError('unsupported analysis profile')
        self.memory=memory;self.profile=profile;self._settings=settings or AnalysisSettings();self.token=uuid4().hex
        self.runtime_budget=RuntimeBudget(self.settings.runtime_limits,
            metered_kinds=frozenset(('read_bytes','scan_bytes')) if self.settings.meter_runtime_io else frozenset())
        self.code_budget=CodeBudget(self.settings.code_limits)
        self.graph_budget=GraphBudget(self.settings.graph_limits,
            metered_kinds=frozenset(('blocks','edges'))
                if self.settings.meter_graph_counts and self.settings.graph_limits==GraphLimits() else frozenset())
        self.scope_budget=ScopeBudget(self.settings.scope_limits)
        self.advanced_budget=AdvancedBudget(self.settings.advanced_limits);self.evidence=EvidenceStore(self.token)
        self._cache={};self._failures={};self._object_work=None
    @property
    def settings(self):return self._settings
    @property
    def cached_sources(self):return tuple(self._cache)
    def cached_result(self,name):
        """Return a completed source without starting work or replaying failures."""
        return self._cache.get(name)
    @property
    def object_work(self):
        if self._object_work is None:
            from object_linking.object_context.models import ObjectWork,ObjectLimits
            self._object_work=ObjectWork(self.settings.object_limits or ObjectLimits())
        return self._object_work
    def require_same_input(self,memory,profile):
        if memory is not self.memory or profile!=self.profile:raise ValueError('analysis session input/profile mismatch')
    def require_options(self,**options):
        for name,value in options.items():
            if value is None:continue
            if name=='module_addresses':value=tuple(dict.fromkeys(value))
            if value!=getattr(self.settings,name):raise ValueError('analysis session setting mismatch: '+name)
    def memo(self,key,factory):
        if key in self._failures:raise self._failures[key]
        if key not in self._cache:
            try:self._cache[key]=factory()
            except Exception as exc:self._failures[key]=exc;raise
        return self._cache[key]
    def get_catalog(self):
        from application.analysis_scope.catalog import recover_catalog
        return self.memo('catalog',lambda:recover_catalog(self.memory,self.settings.module_addresses,profile=self.profile,
            runtime_budget=self.runtime_budget,metadata_limits=self.settings.metadata_limits))
    def get_modules(self):
        c=self.get_catalog();return c.modules,c.discovery.get('scan_complete',False)
    def get_build_info(self):
        from application.analysis_scope.buildinfo import recover_build_info
        return self.memo('build_info',lambda:recover_build_info(self.memory,image_evidence=self.get_catalog().image_evidence,
            runtime_budget=self.runtime_budget,scope_budget=self.scope_budget))
    def get_pc_index(self):return self.memo('pc_index',lambda:PCIndex.from_catalog(self.get_catalog()))
    def get_types(self):
        from runtime_recovery.runtime_metadata import recover_types
        return self.memo('types',lambda:[recover_types(BudgetMemory(self.memory,self.runtime_budget),m.address,
            limits=self.settings.metadata_limits) for m in self.get_catalog().modules if m.status!='invalid'])
    def get_goroutines(self):
        from runtime_recovery.goroutine_recovery import recover_goroutines
        return recover_goroutines(self.memory,profile=self.profile,session=self)
    def get_heap(self):
        from runtime_recovery.heap_recovery import recover_heap
        return recover_heap(self.memory,profile=self.profile,session=self)
    def get_scope(self):
        from application.analysis_scope.recovery import prepare_scope
        return prepare_scope(self.memory,profile=self.profile,session=self)
    def get_code_session(self):
        from reconstruction.control_flow.session import CodeSession
        from application.analysis_scheduling import code_function_order
        return self.memo('code_session',lambda:CodeSession(self.memory,self.get_catalog(),runtime_budget=self.runtime_budget,
            code_budget=self.code_budget,graph_budget=self.graph_budget,function_order=lambda keys:code_function_order(self,keys)))
