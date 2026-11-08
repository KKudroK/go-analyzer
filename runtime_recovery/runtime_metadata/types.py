"""Static Go 1.26 abi.Type graphs, without runtime typemap/reflectOffs canonicalization.

Sources: go1.26.0/src/internal/abi/{type,map}.go and runtime/type.go.
UncommonType method bodies, GC programs, heap values and itabs are separate stages.
"""
from collections import deque
import struct

from runtime_discovery.moduledata import parse_moduledata
from .models import Limits, RecoveryReport
from .reader import Reader, DecodeError, require, add_issue, slice_bounds
from .names import read_name

KINDS = ('invalid','bool','int','int8','int16','int32','int64','uint','uint8','uint16',
         'uint32','uint64','uintptr','float32','float64','complex64','complex128',
         'array','chan','func','interface','map','ptr','slice','string','struct','unsafe.Pointer')
SIZES = {1:1,2:8,3:1,4:2,5:4,6:8,7:8,8:1,9:2,10:4,11:8,12:8,13:4,14:8,
         15:8,16:16,18:8,19:8,20:16,21:8,22:8,23:24,24:16,26:8}


class TypeGraph:
    def __init__(self, memory, candidate, modules, limits):
        self.reader = Reader(memory, limits)
        self.limits = limits
        self.candidate = candidate
        self.modules = modules
        self.queue = deque()
        self.queued = set()
        self.nodes = {}
        self.names = {}
        self.report = RecoveryReport('types', candidate.address, None, [], [], candidate.status, roots=[])

    @staticmethod
    def bounds(candidate):
        return candidate.module.scalar('types'), candidate.module.scalar('etypes')

    def owner(self, address):
        matches = [m for m in self.modules if self.bounds(m)[0] <= address < self.bounds(m)[1]]
        require(len(matches) <= 1, 'ambiguous_type_owner', address=address)
        return matches[0] if matches else None

    def enqueue(self, address):
        if address in self.queued:
            return True
        if len(self.queued) >= self.limits.max_types:
            return False
        self.queued.add(address)
        self.queue.append(address)
        return True

    def name(self, address, bounds):
        key = address, bounds
        if key not in self.names:
            self.names[key] = read_name(self.reader, address, bounds)
        return dict(self.names[key])

    @staticmethod
    def detail_issue(node, error):
        add_issue(node, error)
        if node['details_status'] != 'invalid':
            node['details_status'] = error.issue['status']

    def reference(self, node, role, address, *, expected_kind=None, optional=False, **extra):
        if optional and address == 0:
            return
        ref = dict(role=role, address=address, status='pending', expected_kind=expected_kind, **extra)
        node['references'].append(ref)
        if not address or address % 8:
            ref['status'] = 'invalid'
            self.detail_issue(node, DecodeError('invalid_type_pointer', address=address))
            return
        owner = self.owner(address)
        if owner is None:
            ref['status'] = 'unresolved'
            self.detail_issue(node, DecodeError('type_outside_supplied_modules', status='partial', address=address))
        elif address+48 > self.bounds(owner)[1]:
            ref['status'] = 'invalid'
            self.detail_issue(node, DecodeError('type_header_outside_module', address=address))
        elif not self.enqueue(address):
            ref['status'] = 'unresolved'
            self.detail_issue(node, DecodeError('type_limit', status='partial', address=address))

    def name_field(self, node, address):
        try:
            owner = self.owner(address)
            require(owner is not None, 'name_outside_supplied_modules', status='partial', address=address)
            return self.name(address, self.bounds(owner))
        except DecodeError as exc:
            self.detail_issue(node, exc)
            return dict(name=None, tag=None, tag_bytes_hex=None, exported=None, embedded=None)

    def members(self, address, bounds, width):
        data, length, capacity = struct.unpack('<Qqq', self.reader.read(address, 24, bounds))
        require(0 <= length <= capacity, 'invalid_member_slice')
        require(capacity == 0 or data != 0 and data % (8 if width == 24 else 4) == 0,
                'invalid_member_pointer')
        require(data+capacity*width <= 1 << 64, 'member_slice_overflow')
        require(length <= self.limits.max_members, 'member_limit', status='partial')
        if length:
            owner = self.owner(data)
            require(owner is not None, 'members_outside_supplied_modules', status='partial', address=data)
            bounds = self.bounds(owner)
            require(data+length*width <= bounds[1], 'members_outside_module')
        return data, length, bounds

    def decode(self, address):
        node = dict(address=address, status='valid', base_status='partial', name_status='partial',
                    details_status='partial', name=None, kind=None, size=None,
                    details={}, references=[], issues=[])
        self.nodes[address] = node
        self.report.records.append(node)
        owner = self.owner(address)
        bounds = self.bounds(owner)
        try:
            raw = self.reader.read(address, 48, bounds)
            vals = struct.unpack('<QQIBBBBQQii', raw)
            keys = ('size','pointer_bytes','hash','tflag','alignment','field_alignment','kind_value',
                    'equal_address','gcdata_address','name_offset','ptr_to_this_offset')
            node.update(zip(keys, vals))
            kind = node['kind_value']
            require(1 <= kind < len(KINDS), 'invalid_kind')  # Go 1.26 Kind_ has no flag bits.
            node['kind'] = KINDS[kind]
            require(node['tflag'] & ~63 == 0, 'invalid_tflag')
            require(node['alignment'] in (1,2,4,8) and node['field_alignment'] in (1,2,4,8),
                    'invalid_type_alignment')
            require(node['size'] < 1 << 63 and 0 <= node['pointer_bytes'] <= node['size']
                    and node['pointer_bytes'] % 8 == 0, 'invalid_type_size')
            require(kind not in SIZES or node['size'] == SIZES[kind], 'kind_size_mismatch')
            node['base_status'] = 'valid'
        except DecodeError as exc:
            node['base_status'] = exc.issue['status']
            add_issue(node, exc)
            return
        try:
            require(node['name_offset'] > 0, 'invalid_name_offset')
            info = self.name(bounds[0]+node['name_offset'], bounds)
            name = info['name']
            if node['tflag'] & 2:
                require(name.startswith('*'), 'extra_star_missing')
                name = name[1:]
            require(bool(name), 'empty_type_name')
            node['name'] = name
            node['name_encoding'] = info
            node['name_status'] = 'valid'
        except DecodeError as exc:
            node['name_status'] = exc.issue['status']
            add_issue(node, exc)
        node['details_status'] = 'valid'
        try:
            ptr_offset = node['ptr_to_this_offset']
            if ptr_offset not in (0, -1):
                require(ptr_offset > 0 and bounds[0]+ptr_offset < bounds[1], 'invalid_ptr_to_this_offset')
                self.reference(node, 'ptr_to_this', bounds[0]+ptr_offset, expected_kind=22)
            self.details(node, bounds)
        except DecodeError as exc:
            self.detail_issue(node, exc)

    def details(self, node, bounds):
        kind, address = node['kind_value'], node['address']
        detail = node['details']
        read = self.reader.read
        if kind in (17,18,22,23):
            count = {17:3,18:2,22:1,23:1}[kind]
            words = struct.unpack('<'+'Q'*count, read(address+48, count*8, bounds))
            detail['element'] = words[0]
            self.reference(node, 'element', words[0])
            if kind == 17:
                detail.update(slice_type=words[1], length=words[2])
                self.reference(node, 'slice_type', words[1], expected_kind=23)
            if kind == 18:
                detail['direction'] = words[1]
                require(words[1] in (1,2,3), 'invalid_channel_direction')
        elif kind == 21:
            words = struct.unpack('<7QI', read(address+48, 60, bounds))
            keys = ('key','element','group','hasher','group_size','slot_size','element_offset','flags')
            detail.update(zip(keys, words))
            for role in ('key','element','group'):
                self.reference(node, role, detail[role])
            require(detail['flags'] & ~15 == 0 and detail['element_offset'] <= detail['slot_size'],
                    'invalid_map_layout')
        elif kind in (20,25):
            pkg = self.reader.integer(address+48, 8, bounds)
            detail['package_path'] = self.name_field(node, pkg)['name'] if pkg else ''
            data, length, member_bounds = self.members(address+56, bounds, 24 if kind == 25 else 8)
            key = 'fields' if kind == 25 else 'methods'
            detail[key] = []
            for index in range(length):
                if kind == 25:
                    name, target, offset = struct.unpack('<3Q', read(data+index*24, 24, member_bounds))
                    field = dict(index=index, offset=offset, type_address=target,
                                 **self.name_field(node, name))
                    detail[key].append(field)
                    require(field['name'] is None or bool(field['name']), 'empty_field_name')
                    self.reference(node, f'field:{index}', target, field_offset=offset)
                else:
                    # Go resolves these offsets relative to the module containing
                    # the method entry, which may differ from the interface owner.
                    name, target = struct.unpack('<2i', read(data+index*8, 8, member_bounds))
                    require(name > 0 and member_bounds[0]+name < member_bounds[1], 'invalid_method_name_offset')
                    info = self.name_field(node, member_bounds[0]+name)
                    method = dict(index=index, type_offset=target, **info)
                    detail[key].append(method)
                    require(info['name'] is None or bool(info['name']), 'empty_method_name')
                    if target in (0, -1):
                        method['type_address'] = None
                        method['type_status'] = 'unavailable_linker_sentinel'
                        self.detail_issue(node, DecodeError('method_type_sentinel', status='partial'))
                    else:
                        require(target > 0 and member_bounds[0]+target < member_bounds[1], 'invalid_method_type_offset')
                        method['type_address'] = member_bounds[0]+target
                        self.reference(node, f'method:{index}', member_bounds[0]+target, expected_kind=19)
        elif kind == 19:
            inputs, outword = struct.unpack('<HH', read(address+48, 4, bounds))
            outputs, variadic = outword & 0x7fff, bool(outword & 0x8000)
            require(inputs+outputs <= self.limits.max_members, 'signature_limit', status='partial')
            require(not variadic or inputs > 0, 'variadic_without_input')
            start = address+56+(16 if node['tflag'] & 1 else 0)
            raw = read(start, (inputs+outputs)*8, bounds)
            addresses = [v[0] for v in struct.iter_unpack('<Q', raw)]
            detail.update(inputs=addresses[:inputs], outputs=addresses[inputs:], variadic=variadic)
            for index, target in enumerate(addresses):
                role = f'input:{index}' if index < inputs else f'output:{index-inputs}'
                self.reference(node, role, target, expected_kind=23 if variadic and index == inputs-1 else None)

    def validate_links(self):
        for node in self.report.records:
            for ref in node['references']:
                if ref['status'] != 'pending':
                    continue
                target = self.nodes.get(ref['address'])
                if target is None or target['base_status'] != 'valid':
                    ref['status'] = 'invalid' if target and target['base_status'] == 'invalid' else 'unresolved'
                    self.detail_issue(node, DecodeError('target_type_'+ref['status'],
                              status='invalid' if ref['status'] == 'invalid' else 'partial', address=ref['address']))
                    continue
                try:
                    require(ref['expected_kind'] is None or target['kind_value'] == ref['expected_kind'],
                            'target_kind_mismatch')
                    if 'field_offset' in ref:
                        require(ref['field_offset']+target['size'] <= node['size'], 'field_outside_struct')
                        require(ref['field_offset'] % target['field_alignment'] == 0, 'field_alignment')
                    if node['kind_value'] == 17 and ref['role'] == 'element':
                        require(node['details']['length']*target['size'] == node['size'], 'array_size_mismatch')
                    if node['kind_value'] == 21 and ref['role'] == 'group':
                        require(target['size'] == node['details']['group_size'], 'map_group_size_mismatch')
                    ref['status'] = 'valid'
                except DecodeError as exc:
                    ref['status'] = 'invalid'
                    self.detail_issue(node, exc)

    def run(self):
        try:
            require(self.candidate.status != 'invalid', 'invalid_moduledata')
            table = slice_bounds(self.candidate.module, 'typelinks')
            count = self.candidate.module.slice('typelinks').length
            self.report.expected_count = count
            if count > self.limits.max_types:
                self.report.issues.append(DecodeError('typelink_limit', status='partial').issue)
            bounds = self.bounds(self.candidate)
            for index in range(min(count, self.limits.max_types)):
                root = dict(index=index, offset=None, address=None, status='valid', issues=[])
                self.report.roots.append(root)
                try:
                    offset = self.reader.integer(table[0]+index*4, 4, table, signed=True)
                    root.update(offset=offset, address=bounds[0]+offset)
                    require(offset >= 0 and offset % 8 == 0 and root['address']+48 <= bounds[1], 'invalid_typelink')
                    require(self.enqueue(root['address']), 'type_limit', status='partial')
                except DecodeError as exc:
                    add_issue(root, exc)
                    if exc.issue['code'] == 'read_budget':
                        self.report.issues.append(exc.issue)
                        break
            while self.queue:
                if self.reader.used >= self.limits.max_read_bytes:
                    self.report.issues.append(DecodeError('read_budget', status='partial').issue)
                    break
                self.decode(self.queue.popleft())
            self.validate_links()
            for root in self.report.roots:
                if root['status'] == 'valid':
                    root['status'] = self.nodes.get(root['address'], {}).get('status', 'partial')
        except DecodeError as exc:
            self.report.issues.append(exc.issue)
        self.report.read_bytes = self.reader.used
        return self.report


def recover_types(memory, module_address, *, module_addresses=(), limits=None):
    limits = limits or Limits()
    candidate = parse_moduledata(memory, module_address)
    modules = [candidate]
    for address in dict.fromkeys(module_addresses):
        if address != module_address:
            other = parse_moduledata(memory, address)
            if other.status != 'invalid':
                modules.append(other)
    modules = [m for m in modules if all(v is not None for v in TypeGraph.bounds(m))
               and 0 < TypeGraph.bounds(m)[0] < TypeGraph.bounds(m)[1]]
    if candidate not in modules:
        return RecoveryReport('types', module_address, None, [],
                              [DecodeError('missing_type_bounds', status='partial').issue], candidate.status, roots=[])
    return TypeGraph(memory, candidate, modules, limits).run()
