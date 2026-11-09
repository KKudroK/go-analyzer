"""ABI-seeded types only. A snapshot address match is never a type proof."""
from dataclasses import dataclass
from copy import deepcopy
import re
from shared.analysis import AdvancedLimit
from object_linking.object_context.index import TypeIndex

@dataclass
class TypeContext:
    session_token: str
    index: TypeIndex
    @classmethod
    def from_session(cls,session):return cls(session.token,TypeIndex(t for report in session.get_types() for t in report.records))


def bind_types(function,type_index,*,budget):
    if type_index is not None and (not isinstance(type_index,TypeContext) or type_index.session_token!=function.session_token):raise ValueError('type context session mismatch')
    if function.mode=='machine_fallback':return function
    facts={};groups=[]
    try:
        role_rows=list(function.signature.get('arguments',[]))
        if function.presentation:
            role_rows.extend(row for node in function.nodes if node.kind=='call' for row in node.data.get('results',[]))
        for row in role_rows:
            comps=row['components'];kind=row['type']['kind']
            if row['storage']!='registers':continue
            if kind in ('string','slice') and len(comps)==(2 if kind=='string' else 3):
                groups.append(dict(name=row['name'],kind=kind,basis=row.get('basis',function.signature['status']),components=deepcopy(comps)))
            for c in comps:
                budget.take('go_nodes');v=c.get('value')
                if v is None:continue
                facts[v]=dict(base_name=row['name'],kind=kind,target_type=row['type'].get('target_type'),offset=0,
                    component=c.get('component'),component_offset=c['offset'],basis=row.get('basis',function.signature['status']),type=deepcopy(row['type']))
        # Facts flow through exact-width copies and unanimous phi inputs. They do
        # not flow through arbitrary arithmetic or byte-slot/address coincidences.
        def copy_fact(root):
            # A pure-copy SCC carries one entry value only when every external
            # leaf has the same evidence. A cycle by itself proves no type/value.
            todo=[root];seen=set();leaves=[];width=function.values[root]['width']
            while todo:
                ident=todo.pop();budget.take('go_rewrite_steps')
                if ident in seen:continue
                seen.add(ident)
                if ident in facts:
                    if function.values[ident]['width']!=width:return None
                    leaves.append(facts[ident]);continue
                e=function.expressions.get(ident)
                if e is None or e['op'] not in ('alias','phi') or not e['args'] or e['width']!=width:return None
                todo.extend(e['args'])
            return leaves[0] if leaves and all(x==leaves[0] for x in leaves) else None
        changed=True
        while changed:
            changed=False
            for ident,e in function.expressions.items():
                budget.take('go_rewrite_steps')
                if ident in facts:continue
                operands=e['args'];fact=None
                if e['op'] in ('alias','phi') and operands:fact=copy_fact(ident)
                elif function.presentation and e['op']=='load':
                    source=(function.values[ident].get('detail') or {}).get('passthrough')
                    if source in facts and function.values[source]['width']==e['width']:
                        fact=facts[source]
                elif e['op'] in ('add','sub') and len(operands)==2 and operands[0] in facts:
                    delta=function.values[operands[1]].get('constant');candidate=facts[operands[0]]
                    if candidate['kind']=='ptr' and delta is not None and 0<=delta<1<<31:
                        fact=dict(candidate,offset=candidate['offset']+(delta if e['op']=='add' else -delta))
                if fact is not None:facts[ident]=deepcopy(fact);changed=True
        function.type_facts=facts;function.typed_groups=groups
        for ident,name in function.value_variables.items():
            if ident in facts:function.variables[name]['type_ref']=deepcopy(facts[ident])
        if type_index is None:return function
        for node in function.nodes:
            address=node.children[0] if node.kind=='load' else node.data.get('address') if node.kind=='write_memory' else None
            fact=facts.get(address)
            if not fact or fact['kind']!='ptr' or fact['component']!='scalar':continue
            t=type_index.index.get(fact['target_type'])
            if t is None or t['kind']!='struct' or t.get('details_status')!='valid':continue
            matches=[]
            for field in t.get('details',{}).get('fields',[]):
                budget.take('go_rewrite_steps');child=type_index.index.target(t,'field:'+str(field['index']))
                if child is None or child['size']*8!=node.width or field['offset']!=fact['offset']:continue
                if field['offset']<0 or field['offset']+child['size']>t['size'] or field['offset']%child['alignment']:continue
                name=field.get('name')
                if not isinstance(name,str) or not re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*',name) or name=='_':continue
                matches.append(dict(field=name,field_type=child['address'],field_kind=child['kind'],owner_type=t['address'],offset=field['offset'],
                    base_name=fact['base_name'],basis=fact['basis'],width=node.width,memory_effects_retained=True))
            if len(matches)==1:node.data['typed_access']=matches[0]
    except AdvancedLimit as exc:function.fallback(str(exc))
    return function
