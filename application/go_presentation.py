"""Bind captured code to display prototypes and exact captured string bytes.

These library prototypes enrich presentation only. They never change the
canonical call solver, its signatures, observed values, or taint conclusions.
"""
from collections import defaultdict
from copy import deepcopy
from functools import lru_cache
from importlib.resources import files
import json

from reconstruction.call_context.abi import SCALARS, align, lower_signature
from reconstruction.call_context.models import ABIType, Signature
from reconstruction.call_context.signatures import inferred_abi
from shared.analysis import AdvancedLimit
from shared.runtime_state import BudgetExceeded
from shared.runtime_state.profiles import supports_go_version
from shared.runtime_state.reader import read_evidence, bytes_at


@lru_cache(maxsize=1)
def library_prototypes():
    return json.loads(files('reconstruction.call_context').joinpath(
        'data/go1.26.0-presentation.json').read_text())['functions']


def stored_string_pairs(values, memory, pointer, count, *, budget):
    """Prove a small string array from final ordered stores, never snapshot slots."""
    if type(count) is not int or not 0 < count <= 16:
        return None
    def address(ident, seen=frozenset()):
        budget.take('go_rewrite_steps')
        if ident in seen or len(seen) >= 32:
            return None
        row=values[ident];ops=row.get('operands',[]);constant=row.get('constant')
        if constant is not None:
            return ('absolute',constant)
        if row['kind'] in ('definition','phi') and len(set(ops))==1 and not (row.get('detail') or {}).get('call_output'):
            return address(ops[0],seen|{ident})
        if row['kind'] in ('add','sub') and len(ops)==2 and values[ops[1]].get('constant') is not None:
            base=address(ops[0],seen|{ident})
            if base is None:return None
            delta=values[ops[1]]['constant']*(1 if row['kind']=='add' else -1)
            offset=base[1]+delta
            if not -(1<<63)<=offset<1<<64:return None
            return (base[0],offset)
        return (ident,0)
    base=address(pointer)
    if base is None:return None
    wanted=set(range(0,count*16,8));found={};seen=set()
    while wanted and memory not in seen:
        budget.take('go_rewrite_steps');seen.add(memory)
        if len(seen)>256:return None
        row=values[memory];ops=row.get('operands',[])
        if row['kind'] in ('memory_checkpoint','phi') and len(set(ops))==1:
            memory=ops[0];continue
        if row['kind']!='memory_write' or len(ops)!=3:return None
        old,target,value=ops;where=address(target);width=(row.get('detail') or {}).get('write_width',0)//8
        # Another base may alias the array. A partial/overlapping write must
        # not be replaced by an earlier complete string header.
        if where is None or where[0]!=base[0] or width<=0:return None
        offset=where[1]-base[1]
        overlaps=[slot for slot in wanted if slot<offset+width and offset<slot+8]
        if overlaps:
            if width!=8 or overlaps!=[offset] or values[value].get('constant') is None:return None
            found[offset]=dict(value=values[value]['constant'],store=memory,pc=row['pc'],evidence=row['evidence'])
            wanted.remove(offset)
        memory=old
    if wanted:return None
    return [dict(address=found[i]['value'],length=found[i+8]['value'],stores=[found[i],found[i+8]]) for i in range(0,count*16,16)]


def recover_presentation(session, flow, calls, type_context):
    catalog = session.get_catalog()
    build = session.get_build_info()
    models = library_prototypes()
    types = type_context.index
    byname = defaultdict(list)
    for address, typ in types.records.items():
        if types.get(address) is not None and typ.get('name_status') == 'valid':
            byname[typ.get('name')].append(typ)
    layouts = {}
    rows = {key: dict(session_token=session.token, identity=list(key), calls={},
                     literals=[], issues=[], compact_machine_state=True)
            for key in calls.dataflow_reports}
    cache = {}

    def literal(address, length):
        if (type(address) is not int or type(length) is not int or length<0 or length>4096
                or not 0<=address<1<<64 or address+length>1<<64):
            return None
        cursor=address
        while cursor<address+length:
            mapping=session.memory.find_mapping(cursor)
            if mapping is None or mapping.writable or not mapping.readable:return None
            cursor=min(mapping.end,address+length)
        pair=(address,length)
        if pair not in cache:
            read=read_evidence(session.memory,address,length,budget=session.runtime_budget)
            raw=bytes_at(read,address,length) if length else b''
            cache[pair]=dict(address=address,length=length,bytes_hex=None if raw is None else raw.hex(),read=read.to_dict())
        result=deepcopy(cache[pair])
        return result if result['bytes_hex'] is not None else None

    def prototype(key, work):
        if key in layouts:
            return layouts[key]
        layouts[key] = None
        entry = catalog.entries.get(key)
        if entry is None or key in catalog.ambiguous or entry.function.get('status') != 'valid':
            return None
        fn = entry.function
        version = build.for_module(key[0])
        if not version or not supports_go_version(version.get('go_version')):
            return None
        if inferred_abi(entry, 'machine_metadata') != 'go_internal':
            return None
        name = fn['name']
        spec = models.get(name)
        if name in ('main.main', 'main.init') and fn['metadata']['args_size'] == 0:
            spec = dict(arguments=[], results=[], receiver=None, variadic=False,
                        source='Go language main/init contract', sha256=None)
        if spec is None:
            return None
        if name not in ('main.main', 'main.init'):
            source = entry.entry_source
            path = source.get('value', '').replace('\\', '/')
            if source.get('status') != 'valid' or not (path == spec['source'] or path.endswith('/src/' + spec['source'])):
                return None
        def shape(item):
            kind, label = item['kind'], item['name']
            target = byname.get(label.removeprefix('*'), []) if kind == 'ptr' else []
            return ABIType(kind, *SCALARS[kind], target_type=target[0]['address'] if len(target) == 1 else None)
        args = ([spec['receiver']] if spec['receiver'] else []) + spec['arguments']
        size = 0
        for item in args:
            typ = shape(item)
            size = align(size, typ.alignment) + typ.size
        if align(size, 8) != fn['metadata']['args_size']:
            return None
        sig = Signature(tuple(shape(t) for t in spec['arguments']), tuple(shape(t) for t in spec['results']),
                        receiver=shape(spec['receiver']) if spec['receiver'] else None, variadic=spec['variadic'])
        layout = lower_signature(sig, budget=work)
        if not layout.complete:
            return None
        raw = layout.to_dict()
        for group, descriptions in ((raw['arguments'], args), (raw['results'], spec['results'])):
            for row, description in zip(group, descriptions):
                row['type']['display_name'] = description['name']
        result = dict(symbol=name, entry_pc=fn['entry_pc'], identity=list(key), layout=raw,
            variadic=spec['variadic'], status='modeled', evidence=dict(
                basis='version_source_path_argument_size_checked_library_prototype',
                source=spec['source'], source_sha256=spec['sha256'], prototype_version='go1.26.0',go_version=version['go_version'],
                args_size=fn['metadata']['args_size'], source_evidence=deepcopy(entry.entry_source),
                binary_type_proof=False))
        layouts[key] = result
        return result

    sites = {(tuple(c.caller), c.address): c for c in flow.calls}
    for key, df in calls.dataflow_reports.items():
        row = rows[key]
        work = session.advanced_budget.stage('go').for_function(key)
        try:
            row['signature'] = prototype(key, work)
            for call in df.calls:
                work.take('go_nodes')
                site = sites.get((key, call['pc']))
                if (site is None or site.status != 'resolved' or site.target_kind != 'entry'
                        or site.boundary_status not in ('verified', 'not_decoded') or not site.callee):
                    continue
                target = site.callee
                owner = (target['module_address'], target['index'])
                if owner in catalog.ambiguous or owner not in catalog.entries:
                    continue
                # A possible indirect target is not an exact static callee.
                if call['target'].get('constant') != target['entry_pc']:
                    continue
                spec = prototype(owner, work)
                binding = dict(symbol=target['name'], entry_pc=target['entry_pc'], identity=list(owner),
                               status='symbol_only', arguments=[], results=[], literal_arguments={},
                               callsite_evidence=site.to_dict())
                if spec is not None:
                    binding.update(deepcopy(spec))
                    if target['name']=='runtime.newobject':
                        argument=binding['layout']['arguments'][0]
                        register=argument['components'][0]['register']
                        address=df.values[call['incoming_registers'][register]].get('constant')
                        allocated=types.get(address)
                        if allocated and allocated.get('name_status')=='valid':
                            binding['allocation']=dict(type_address=address,name=allocated['name'],size=allocated['size'],
                                basis='validated_runtime_type_at_constant_newobject_argument')
                            binding['layout']['results'][0]['type'].update(kind='ptr',target_type=address,
                                display_name='*'+allocated['name'])
                row['calls'][call['pc']] = binding
                if spec is None:
                    continue
                for argument in spec['layout']['arguments']:
                    if argument['storage'] != 'registers':
                        continue
                    components = argument['components']
                    values = [df.values[call['incoming_registers'][c['register']]].get('constant') for c in components]
                    if argument['type'].get('display_name')=='[]string' and len(components)==3:
                        # These pinned library models copy arg into Cmd.Args;
                        # callers cannot observe mutation/retention of the
                        # original slice or its capacity. A signature alone
                        # cannot authorize this substitution for other calls.
                        if target['name'] not in ('os/exec.Command','os/exec.CommandContext'):continue
                        count=values[1];capacity=values[2]
                        if type(count) is not int or type(capacity) is not int or not 0<count<=capacity<1<<63:continue
                        pointer=call['incoming_registers'][components[0]['register']]
                        pairs=stored_string_pairs(df.values,call['memory'],pointer,count,budget=work)
                        if pairs is None:continue
                        elements=[literal(p['address'],p['length']) for p in pairs]
                        if any(e is None for e in elements):continue
                        for element,pair in zip(elements,pairs):element['stores']=pair['stores']
                        binding.setdefault('literal_slices',{})[argument['index']]=dict(elements=elements,
                            basis='final_ordered_stores_and_captured_readonly_string_bytes',memory=call['memory'],pointer_value=pointer,
                            callee_semantics='modeled_command_copies_argument_strings_without_retaining_slice')
                        row['literals'].extend(dict(e,pc=call['pc'],argument_index=argument['index']) for e in elements)
                        continue
                    if argument['type']['kind'] != 'string':continue
                    if len(values) != 2 or any(type(v) is not int for v in values):
                        continue
                    address, length = values
                    value=literal(address,length)
                    if value is None:
                        row['issues'].append('literal_not_proven_readonly_and_captured')
                        continue
                    value.update(pc=call['pc'], argument_index=argument['index'],
                                   basis='constant_string_pair_and_captured_readonly_bytes')
                    binding['literal_arguments'][argument['index']] = value
                    row['literals'].append(value)
        except (AdvancedLimit, BudgetExceeded) as exc:
            row['issues'].append(str(exc))
    return rows
