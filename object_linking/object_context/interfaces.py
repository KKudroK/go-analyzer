"""Go1.26 interface data is direct according to TFlag, never Kind flag bits."""
from shared.runtime_state import BudgetExceeded
from .models import ValueRecord, ObjectLimit
from .values import read_value, child, fail, DecodeStop


def decode_interface(memory, view, *, types, allocations, profile, budget, work, record=None):
    record = record or ValueRecord(view, kind='interface')
    try:
        t = types.get(view.type_address)
        if t is None or t.get('details_status') != 'valid' or 'methods' not in t['details']:
            fail(record, 'interface_methods_unresolved')
        layout = profile.structs['eface' if not t['details']['methods'] else 'iface']['fields']
        def read(address, size):
            return read_value(memory, record, address, size,
                              allocations=allocations, budget=budget, work=work)
        raw = read(view.address, 16)
        first = int.from_bytes(raw[:8], 'little')
        data_address = view.address + layout['data']['offset']
        data = int.from_bytes(raw[8:16], 'little')
        record.value = dict(first_word=first, data_word=data, nil=first == 0,
                            dynamic_type=None, storage=None)
        if first == 0:
            if data:
                fail(record, 'nil_interface_with_data', 'invalid')
            return record
        if first % 8:
            fail(record, 'unaligned_interface_metadata', 'invalid')
        type_address = first
        if t['details']['methods']:
            fields = profile.structs['itab']['fields']
            raw = read(first, fields['fun']['offset'] + 8)
            def value(name):
                f = fields[name]
                return int.from_bytes(raw[f['offset']:f['offset'] + f['size']], 'little')
            inter, type_address, hash_, fun = (value(k) for k in ('inter','type','hash','fun'))
            record.value['itab_address'] = first
            if inter != view.type_address:
                fail(record, 'itab_interface_mismatch_or_unresolved_canonical_type')
            if not fun:
                fail(record, 'itab_no_implementation', 'invalid')
            mapping = memory.find_mapping(fun)
            if mapping is None or not mapping.executable:
                fail(record, 'itab_method_code_unresolved')
        dynamic = types.get(type_address)
        record.value['dynamic_type'] = type_address
        if dynamic is None:
            fail(record, 'dynamic_type_unresolved')
        if t['details']['methods']:
            # runtime.getitab sets Hash=0 for dynamically generated itabs.
            record.value['itab_hash'] = hash_
            record.value['itab_hash_basis'] = 'zero_hash_allowed' if hash_ == 0 else 'type_hash_match'
            if hash_ not in (0, dynamic['hash']):
                fail(record, 'itab_type_hash_mismatch', 'invalid')
        direct = bool(dynamic['tflag'] & profile.constants['tflag_direct_iface'])
        if direct != (dynamic['size'] == dynamic['pointer_bytes'] == profile.pointer_size):
            fail(record, 'direct_interface_invariant', 'invalid')
        record.value.update(dynamic_name=dynamic.get('name'), storage='direct' if direct else 'indirect')
        target_address = data_address if direct else data
        if not direct and not data and dynamic['size']:
            fail(record, 'null_indirect_interface_data', 'invalid')
        child(record, '<dynamic>', target_address, dynamic, source_address=data_address,
              relationship='interface_value', basis='interface_dynamic_type', work=work)
        if t['details']['methods']:
            record.value['methods']=[]
            for method in t['details']['methods']:
                work.take('members')
                index=len(record.value['methods']);target=types.target(t,'method:'+str(index))
                slot=first+fields['fun']['offset']+index*8
                code=int.from_bytes(read(slot,8),'little');mapping=memory.find_mapping(code)
                ok=bool(code and mapping is not None and mapping.executable and target and target['kind']=='func')
                record.value['methods'].append(dict(index=index,name=method.get('name'),code_address=code,
                    type_address=target['address'] if target else None,slot_address=slot,
                    status='valid' if ok else 'partial',reason=None if ok else 'method_code_or_type_unresolved'))
    except DecodeStop:
        pass
    except (BudgetExceeded, ObjectLimit) as exc:
        record.issue(str(exc))
    except ValueError as exc:
        record.issue('invalid_interface_range', 'invalid', message=str(exc))
    return record
