"""Finite by-value type expansion. Pointer targets are references, not recursion."""
from .models import ABIType,Signature
from .abi import SCALARS

class TypeResolver:
    def __init__(self,types,budget):self.types=types;self.budget=budget;self.cache={}
    def resolve(self,address,stack=()):
        if address in self.cache:return self.cache[address]
        if address in stack or len(stack)>=32:raise ValueError('recursive_or_deep_value_type')
        self.budget.take('signature_nodes');t=self.types.get(address)
        if t is None:raise ValueError('unresolved_signature_type')
        kind=t['kind'];fields=();element=None;length=None;target=None
        if kind in ('struct','array'):
            if t.get('details_status')!='valid':raise ValueError('partial_aggregate_type')
            if kind=='struct':
                members=[]
                for f in t['details'].get('fields',[]):
                    child=self.types.target(t,'field:'+str(f['index']))
                    if child is None:raise ValueError('unresolved_field_type')
                    shape=self.resolve(child['address'],stack+(address,));offset=f['offset']
                    if offset<0 or offset+shape.size>t['size'] or offset%shape.alignment:raise ValueError('invalid_field_layout')
                    members.append((offset,f.get('name') or 'field_'+str(f['index']),shape))
                fields=tuple(members)
            else:
                child=self.types.target(t,'element')
                if child is None:raise ValueError('unresolved_element_type')
                element=self.resolve(child['address'],stack+(address,));length=t['details'].get('length')
                if type(length) is not int or length<0 or length*element.size!=t['size']:raise ValueError('invalid_array_layout')
        elif kind not in SCALARS or (t['size'],t['alignment'])!=SCALARS[kind]:raise ValueError('invalid_scalar_type_layout')
        if kind in ('ptr','slice'):
            child=self.types.target(t,'element');target=child['address'] if child else None
        shape=ABIType(kind,t['size'],t['alignment'],address,target,fields,element,length)
        self.cache[address]=shape;return shape
    def signature(self,address,*,receiver=None):
        t=self.types.get(address)
        if t is None or t['kind']!='func' or t.get('details_status')!='valid':raise ValueError('unresolved_function_type')
        detail=t['details'];groups=[]
        for role,key in (('input','inputs'),('output','outputs')):
            if key not in detail:raise ValueError('missing_signature_members')
            values=[]
            for i,address in enumerate(detail[key]):
                target=self.types.target(t,f'{role}:{i}')
                if target is None or target['address']!=address:raise ValueError('unresolved_signature_member')
                values.append(self.resolve(address))
            groups.append(tuple(values))
        return Signature(*groups,receiver=receiver,variadic=bool(detail.get('variadic')))
