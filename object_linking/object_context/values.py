"""Decode one bounded typed view; graph traversal owns following references."""
import math
import struct
from shared.runtime_state import BudgetExceeded
from shared.runtime_state.reader import read_evidence, bytes_at
from .models import ValueRecord, ObjectLimit


class DecodeStop(Exception):
    pass


def fail(record, code, status='partial', **details):
    record.issue(code, status, **details)
    raise DecodeStop(code)


def check_storage(record, address, size, allocations):
    location = allocations.locate_target(address, size)
    status = location['status']
    if status not in ('occupied', 'unclassified'):
        fail(record, 'storage_' + status, 'invalid' if status in
             ('invalid_address', 'outside_payload', 'free', 'ambiguous') else 'partial', address=address)
    if status == 'occupied' and location['initialization'] not in ('bitmap', 'scan_frontier'):
        fail(record, 'initialization_unproven', address=address)
    return location


def read_value(memory, record, address, size, *, allocations, budget, work):
    check_storage(record, address, size, allocations)
    work.take('total_value_bytes', size)
    evidence = read_evidence(memory, address, size, budget=budget)
    record.evidence.append(evidence.to_dict())
    data = bytes_at(evidence, address, size)
    if data is None:
        fail(record, 'value_bytes_missing', address=address, size=size)
    return data


def child(record, path, address, target, *, source_address, relationship, basis, work, charged=False):
    if not charged:
        work.take('members')
    record.children.append(dict(path=path, address=address,
        type_address=target['address'] if target else None,
        extent=target['size'] if target else None,
        source_address=source_address, relationship=relationship, basis=basis))


def number(value):
    return value if math.isfinite(value) else 'nan' if math.isnan(value) else '-inf' if value < 0 else 'inf'


def decode_value(memory, view, *, types, allocations, profile, budget, work):
    record = ValueRecord(view)
    try:
        t = types.get(view.type_address)
        if t is None:
            fail(record, 'type_unresolved')
        record.kind, record.type_name = t['kind'], t.get('name')
        if (view.extent != t['size'] or view.address % t['alignment']
                or view.address == 0 and view.extent):
            fail(record, 'invalid_typed_view', 'invalid')
        record.storage = check_storage(record, view.address, view.extent, allocations)
        kind, address, size = t['kind'], view.address, view.extent
        def read(a, n):
            return read_value(memory, record, a, n, allocations=allocations, budget=budget, work=work)
        if kind in ('int','int8','int16','int32','int64','uint','uint8','uint16','uint32','uint64','uintptr','bool'):
            data = read(address, size)
            record.value = int.from_bytes(data, 'little', signed=kind.startswith('int'))
            if kind == 'bool':
                if record.value not in (0, 1):
                    fail(record, 'invalid_bool', 'invalid')
                record.value = bool(record.value)
        elif kind in ('float32','float64','complex64','complex128'):
            data = read(address, size)
            code = ('f' if kind in ('float32','complex64') else 'd')
            values = struct.unpack('<' + code * (2 if kind.startswith('complex') else 1), data)
            record.value = (dict(real=number(values[0]), imag=number(values[1]), bits_hex=data.hex())
                            if len(values) == 2 else dict(number=number(values[0]), bits_hex=data.hex()))
        elif kind == 'string':
            pointer, length = struct.unpack('<Qq', read(address, 16))
            record.value = dict(data_address=pointer, length=length, text=None, bytes_hex=None)
            if length < 0 or length and (pointer == 0 or pointer + length > 1 << 64):
                fail(record, 'invalid_string_header', 'invalid')
            amount = min(length, work.limits.max_value_bytes)
            record.value['decoded_bytes'] = amount
            # Validate the declared extent against known allocations without reading all of it.
            if length:
                check_storage(record, pointer, length, allocations)
            data = read(pointer, amount) if amount else b''
            record.value['bytes_hex'] = data.hex()
            try:
                record.value.update(text=data.decode('utf-8'), encoding_status='utf8')
            except UnicodeDecodeError:
                record.value.update(text=None, encoding_status='invalid_utf8')
            if amount < length:
                record.issue('value_bytes_limit', decoded_bytes=amount, declared_bytes=length)
        elif kind == 'struct':
            fields = t.get('details', {}).get('fields')
            if fields is None:
                fail(record, 'struct_fields_unresolved')
            for field in fields:
                work.take('members')
                target = types.target(t, 'field:' + str(field['index']))
                if target is None:
                    record.issue('field_type_unresolved', field_index=field['index'])
                    continue
                offset = field['offset']
                if offset < 0 or offset + target['size'] > size or offset % target['field_alignment' if 'field_alignment' in target else 'alignment']:
                    record.issue('field_outside_view', 'invalid', field_index=field['index'])
                    continue
                child(record, field.get('name') or f'<field:{field["index"]}>', address+offset, target,
                      source_address=address+offset, relationship='field', basis='type_field_layout', work=work, charged=True)
            if t.get('details_status') != 'valid':
                record.issue('struct_details_partial')
        elif kind in ('array', 'slice'):
            target = types.target(t, 'element')
            if target is None:
                fail(record, 'element_type_unresolved')
            element_size = target['size']
            if kind == 'slice':
                pointer, length, capacity = struct.unpack('<Qqq', read(address, 24))
                record.value = dict(data_address=pointer, length=length, capacity=capacity, nil=pointer == 0)
                if (length < 0 or capacity < length or capacity and pointer == 0
                        or pointer + capacity * element_size > 1 << 64):
                    fail(record, 'invalid_slice_header', 'invalid')
                if length:
                    check_storage(record, pointer, length * element_size, allocations)
            else:
                pointer, length = address, t.get('details', {}).get('length')
                if length is None or length < 0 or length * element_size != size:
                    fail(record, 'invalid_array_length', 'invalid')
                record.value = dict(length=length)
            count = min(length, work.limits.max_elements)
            for i in range(count):
                child(record, f'[{i}]', pointer + i * element_size, target, source_address=address,
                      relationship='element', basis='slice_header' if kind == 'slice' else 'array_layout', work=work)
            if count < length:
                record.issue('elements_limit', visited=count, declared=length)
        elif kind in ('ptr', 'unsafe.Pointer'):
            pointer = int.from_bytes(read(address, 8), 'little')
            record.value = dict(address=pointer, nil=pointer == 0)
            if pointer:
                target = types.target(t, 'element') if kind == 'ptr' else None
                child(record, '*', pointer, target, source_address=address, relationship='pointer',
                      basis='typed_pointer_field' if target else 'untyped_pointer', work=work)
                if kind == 'ptr' and target is None:
                    record.issue('pointer_type_unresolved')
        elif kind == 'map':
            from .maps import decode_map
            decode_map(memory, view, types=types, allocations=allocations,
                       profile=profile, budget=budget, work=work, record=record)
        elif kind == 'func':
            from .functions import decode_function_value
            return decode_function_value(memory,view,types=types,allocations=allocations,
                                         profile=profile,budget=budget,work=work,record=record)
        elif kind == 'interface':
            from .interfaces import decode_interface
            return decode_interface(memory, view, types=types, allocations=allocations,
                                    profile=profile, budget=budget, work=work, record=record)
        else:
            data = read(address, min(size, work.limits.max_value_bytes))
            record.value = dict(bytes_hex=data.hex())
            record.issue('unsupported_value_kind', 'unsupported', kind=kind)
    except DecodeStop:
        pass
    except (BudgetExceeded, ObjectLimit) as exc:
        record.issue(str(exc))
    except ValueError as exc:
        record.issue('invalid_address_range', 'invalid', message=str(exc))
    return record
