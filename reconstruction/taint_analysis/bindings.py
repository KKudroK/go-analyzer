"""Resolve positions without inferring function signatures from register numbers."""
from .policy import integer
from .models import Binding
from .transfer import node_key,position

class Resolver:
    def __init__(self,irs,reports,calls,graph,catalog=None):
        self.irs={ir.identity:ir for ir in irs};self.reports=reports;self.calls=calls;self.graph=graph
        self.catalog={k:ir.function for k,ir in self.irs.items()}
        if catalog is not None:self.catalog.update({k:e.function for k,e in catalog.entries.items()})
        self.call_events=[]
        for key,df in reports.items():
            instructions={i.pc:i for i in self.irs[key].instructions}
            for call in df.calls:
                ins=instructions.get(call['pc']);effects=[] if ins is None else [e for e in ins.effects if e.kind=='call']
                if len(effects)!=1 or effects[0].expr.op!='const':continue
                target=effects[0].expr.value;owners=[k for k,fn in self.catalog.items() if fn.get('entry_pc')==target]
                if len(owners)==1:self.call_events.append((key,owners[0],call))
    def select(self,spec):
        if 'name' in spec:found=[k for k,fn in self.catalog.items() if fn.get('name')==spec['name']]
        else:
            key=(integer(spec['module_address']),integer(spec['function_index']));found=[key] if key in self.catalog else []
        if len(found)!=1:raise ValueError('function_selector_missing_or_ambiguous')
        key=found[0]
        if 'entry_pc' in spec and integer(spec['entry_pc'])!=self.catalog[key].get('entry_pc'):raise ValueError('function_entry_mismatch')
        return key
    def entry_state(self,key):
        values=self.reports[key].values;registers={v['detail']['machine_register']:i for i,v in values.items() if v['kind']=='entry'}
        memory=next((i for i,v in values.items() if v['kind']=='entry_memory'),None)
        return dict(registers=registers,memory=memory,cells=[])
    def events(self,rule,key):
        point=rule['point']
        if point.startswith('call_'):
            for caller,callee,call in self.call_events:
                if callee==key and ('pc' not in rule or integer(rule['pc'])==call['pc']):
                    state=call.get('incoming_state' if point=='call_before' else 'outgoing_state')
                    if state:yield caller,call['pc'],state,call
        elif key in self.reports:
            df=self.reports[key]
            if point=='entry':yield key,self.catalog[key]['entry_pc'],self.entry_state(key),{}
            elif point=='return':
                for r in df.returns:
                    if 'pc' not in rule or integer(rule['pc'])==r['pc']:yield key,r['pc'],r['state'],r
            elif point=='store':
                for ident,v in df.values.items():
                    if v['kind']=='memory_write' and ('pc' not in rule or integer(rule['pc'])==v['pc']):yield key,v['pc'],{},dict(store=ident)
    def memory_nodes(self,identity,pc,state,base,offset,size):
        if size>65536:raise ValueError('memory_policy_size_limit')
        lower,upper=(0,1<<64) if base=='absolute' else (-(1<<63),1<<63)
        if not lower<=offset<upper or offset+size>upper:raise ValueError('memory_policy_range_overflow')
        if state.get('memory') is None:raise ValueError('memory_epoch_unavailable')
        cells={(c['base'],c['offset']):c['value'] for c in state.get('cells',[])};nodes=[]
        for i in range(size):
            self.graph.budget.take('taint_steps');at=(base,offset+i)
            cell=cells.get((base,(offset+i)&((1<<64)-1)))
            address=self.graph.virtual(identity,pc,'policy_address',width=64,address=at)
            node=self.graph.virtual(identity,pc,'load',width=8,operands=(address[2],state['memory']),detail=dict(load_cells=[cell]))
            nodes.append(node)
        return nodes,(base,offset,size,state['memory'])
    def locate(self,rule,identity,signature_key,pc,state,event):
        loc=rule['location'];kind=loc['kind'];memory=None;nodes=[]
        if kind=='register':
            name=loc['name'];value=state.get('registers',{}).get(name)
            if value is None:raise ValueError('register_state_unavailable')
            nodes=[node_key(identity,value)]
        elif kind.startswith('store_'):
            row=self.reports[identity].values[event['store']];args=row.get('operands',[])
            if len(args)<3:raise ValueError('store_operands_unavailable')
            nodes=[node_key(identity,args[1 if kind=='store_address' else 2])]
        elif kind=='memory':
            base=loc['base'];offset=integer(loc.get('offset',0),signed=True)
            if base=='register':
                value=state.get('registers',{}).get(loc['register']);pos=position(self.graph.nodes.get(node_key(identity,value),{}))
                if pos is None:raise ValueError('memory_base_unproven')
                base,off=pos;offset+=off
            elif base=='absolute':offset+=integer(loc['address'])
            nodes,memory=self.memory_nodes(identity,pc,state,base,offset,integer(loc['size']))
        else:
            signatures=None if self.calls is None else self.calls.signatures
            sig=None if signatures is None else signatures.records.get(signature_key)
            if sig is None or sig.status not in ('associated','assumed') or sig.layout is None or not sig.layout.complete:raise ValueError('signature_or_ABI_unavailable')
            if kind=='result' and rule['point'] not in ('call_after','return'):raise ValueError('results_require_return_or_call_after')
            if kind=='argument' and rule['point'] not in ('entry','call_before'):raise ValueError('arguments_require_entry_or_call_before')
            rows=sig.layout.arguments if kind=='argument' else sig.layout.results
            rows=[r for r in rows if r['index']==loc['index']]
            if len(rows)!=1:raise ValueError('ABI_member_unavailable')
            row=rows[0];parts=row['components']
            if loc.get('projection')=='payload':
                if row['type']['kind'] not in ('slice','string','ptr','unsafe.Pointer'):raise ValueError('unsupported_payload_type')
                if row['storage']!='registers':raise ValueError('stack_payload_pointer_not_statically_resolved')
                data=next((c for c in parts if c['component'] in ('data','scalar')),None)
                value=None if data is None else state.get('registers',{}).get(data['register'])
                pos=position(self.graph.nodes.get(node_key(identity,value),{}))
                if pos is None:raise ValueError('payload_pointer_not_statically_resolved')
                nodes,memory=self.memory_nodes(identity,pc,state,*pos,integer(loc['size']))
            elif row['storage']=='registers':
                for c in parts:
                    if 'component' in loc and c['path']!=loc['component']:continue
                    value=state.get('registers',{}).get(c['register'])
                    if value is None:raise ValueError('ABI_register_unavailable')
                    nodes.append(node_key(identity,value))
            else:
                sp=state.get('registers',{}).get('rsp');pos=position(self.graph.nodes.get(node_key(identity,sp),{}))
                if pos is None:raise ValueError('ABI_stack_base_unavailable')
                bias=8 if rule['point'] in ('entry','return') else 0
                nodes,memory=self.memory_nodes(identity,pc,state,pos[0],pos[1]+bias+row['stack_offset'],row['size'])
        if not nodes:raise ValueError('policy_location_unavailable')
        return Binding(rule,identity,pc,nodes,state,signature_key,memory,event)
    def bind(self,rule):
        key=self.select(rule['function']);result=[]
        for identity,pc,state,event in self.events(rule,key):result.append(self.locate(rule,identity,key,pc,state,event))
        if not result:raise ValueError('policy_event_not_recovered_in_selected_scope')
        return result
