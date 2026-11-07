"""No global type-scan-to-PC guessing; exact typed bindings or explicit assumptions."""
from dataclasses import replace
from code_analysis.models import AdvancedLimit
from .models import ABIType,Signature,SignatureEvidence,SignatureIndex
from .types import TypeResolver
from .abi import type_from_hint,lower_signature
from .function_values import bindings_from_function_value
from .method_bindings import bindings_from_interface

PROFILE='go1.26.0-linux-amd64'
def number(v):
    if isinstance(v,str):v=int(v,0)
    if type(v) is not int or not 0<=v<1<<64:raise ValueError('invalid signature address/index')
    return v

def validate_hints(hints):
    if not isinstance(hints,dict) or hints.get('schema_version')!=1 or hints.get('profile')!=PROFILE:raise ValueError('unsupported signature-file schema/profile')
    if set(hints)-{'schema_version','profile','functions'}:raise ValueError('unknown signature-file fields')
    rows=hints.get('functions')
    if not isinstance(rows,list) or len(rows)>10000:raise ValueError('invalid signature-file functions')
    return hints

def same_type(a,b):
    if a is None or b is None:return a==b
    if a.type_address is not None and b.type_address is not None and a.type_address!=b.type_address:return False
    if (a.kind,a.size,a.alignment,a.length)!=(b.kind,b.size,b.alignment,b.length):return False
    return (same_type(a.element,b.element) and len(a.fields)==len(b.fields)
        and all(x[0]==y[0] and same_type(x[2],y[2]) for x,y in zip(a.fields,b.fields)))
def same_signature(a,b):
    return (a.variadic==b.variadic and a.hidden==b.hidden and same_type(a.receiver,b.receiver)
        and len(a.inputs)==len(b.inputs) and len(a.outputs)==len(b.outputs)
        and all(same_type(x,y) for x,y in zip(a.inputs+a.outputs,b.inputs+b.outputs)))

def inferred_abi(entry,binding):
    fn=entry.function;meta=fn.get('metadata') or {};name=fn.get('name') or ''
    if meta.get('flags',4)&6 or '[go.shape.' in name or name.endswith('.abi0'):return 'unknown'
    if meta.get('func_id',-1)!=0 and binding!='itab_method':return 'unknown'
    return 'go_internal'

def resolve_signatures(catalog,types,evidence,*,views=(),hints=None,budget):
    result=SignatureIndex(evidence.session_token)
    resolver=TypeResolver(types,budget);owners={};candidates={}
    for key,entry in catalog.entries.items():
        pc=entry.function.get('entry_pc')
        if pc is None:continue
        result.records[key]=SignatureEvidence(key,pc);candidates[key]=[];owners.setdefault(pc,[]).append(entry)
    def add(entry,signature,abi,source,context,status):
        budget.take('signature_bindings')
        candidates[entry.key].append((signature,abi,status))
        result.records[entry.key].evidence.append(dict(kind=source,context=context,status=status,
            session_token=evidence.session_token,identity=list(entry.key),entry_pc=entry.function['entry_pc']))
    try:
        for record in views:
            for binding in bindings_from_function_value(record)+bindings_from_interface(record):
                budget.take('signature_bindings');result.bindings.append(binding)
                found=owners.get(binding['code_address'],[])
                if len(found)!=1 or found[0].function.get('status')!='valid' or found[0].key in catalog.ambiguous:
                    result.issues.append(dict(reason='binding_code_owner_not_unique_entry',binding=binding));continue
                entry=found[0]
                try:
                    receiver=ABIType('unsafe.Pointer',8,8) if binding['kind']=='itab_method' else None
                    signature=resolver.signature(binding['type_address'],receiver=receiver)
                    add(entry,signature,inferred_abi(entry,binding['kind']),binding['kind'],dict(binding['context'],reads=binding['reads']),'associated')
                except ValueError as exc:result.records[entry.key].issues.append(str(exc))
        if hints is not None:
            for hint in validate_hints(hints)['functions']:
                if not isinstance(hint,dict) or set(hint)-{'module_address','function_index','name','entry_pc','abi','inputs','outputs','receiver','variadic','hidden'}:raise ValueError('invalid signature hint')
                if 'name' in hint:
                    found=[e for e in catalog.entries.values() if e.function.get('name')==hint['name']]
                    if 'module_address' in hint or 'function_index' in hint:raise ValueError('choose name or exact identity selector')
                else:
                    key=(number(hint.get('module_address')),number(hint.get('function_index')))
                    found=[catalog.entries[key]] if key in catalog.entries else []
                if len(found)!=1 or number(hint.get('entry_pc'))!=found[0].function.get('entry_pc') or found[0].key in catalog.ambiguous:raise ValueError('signature hint target is missing, ambiguous or wrong entry')
                entry=found[0]
                if entry.function.get('status')!='valid':raise ValueError('signature hint target metadata is incomplete')
                def shape(value):
                    if isinstance(value,dict) and set(value)=={'type_address'}:return resolver.resolve(number(value['type_address']))
                    budget.take('signature_nodes');return type_from_hint(value)
                groups=[]
                for key in ('inputs','outputs'):
                    members=hint.get(key)
                    if not isinstance(members,list) or len(members)>4096:raise ValueError('signature hint needs bounded input/output lists')
                    groups.append(tuple(shape(m) for m in members))
                if type(hint.get('variadic',False)) is not bool:raise ValueError('invalid variadic hint')
                hidden=hint.get('hidden',[])
                if not isinstance(hidden,list) or len(hidden)>16 or any(not isinstance(x,str) for x in hidden):raise ValueError('invalid hidden argument hint')
                signature=Signature(*groups,receiver=shape(hint['receiver']) if hint.get('receiver') is not None else None,
                    variadic=hint.get('variadic',False),hidden=tuple(hidden))
                abi=hint.get('abi','unknown')
                if abi not in ('go_internal','abi0','cgo','unknown'):raise ValueError('unsupported ABI hint')
                add(entry,signature,abi,'user_signature',hint,'assumed')
        for key,choices in candidates.items():
            if not choices:continue
            row=result.records[key];signature,abi,status=choices[0]
            if any(not same_signature(signature,s) or abi!=a for s,a,_ in choices[1:]):
                row.status='conflicting';row.issues.append('signature_or_abi_conflict');continue
            row.signature=signature;row.abi=abi;row.status='associated' if any(s=='associated' for _,_,s in choices) else status
            row.layout=lower_signature(signature,budget=budget,abi=abi)
    except AdvancedLimit as exc:result.issues.append(dict(reason=str(exc)))
    return result
