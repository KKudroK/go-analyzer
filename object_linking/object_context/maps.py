"""Bounded Go1.26 Swiss-map enumeration over independently typed memory views."""
from bisect import bisect_left
from .values import read_value, check_storage, child, fail, DecodeStop
from .models import TypedView, ObjectLimit
from .map_layout import map_layout


class MapDecoder:
    def __init__(self, memory, view, *, types, allocations, profile, budget, work, record):
        self.memory, self.view, self.types = memory, view, types
        self.allocations, self.profile, self.budget, self.work = allocations, profile, budget, work
        self.record = record
        self.constants = profile.constants.get('swiss_map')
        self.groups_visited = 0
        self.group_ranges = []

    def read(self, address, size):
        return read_value(self.memory, self.record, address, size,
                          allocations=self.allocations, budget=self.budget, work=self.work)

    def structure(self, address, name):
        if not address or address % 8:
            fail(self.record, 'unaligned_map_' + name, 'invalid', address=address)
        layout = self.profile.structs[name]
        raw = self.read(address, layout['size'])
        return {k: int.from_bytes(raw[f['offset']:f['offset'] + f['size']], 'little',
                                  signed=k in ('dirLen', 'index'))
                for k, f in layout['fields'].items()}

    def component(self, address, role):
        target = self.layout[role]
        indirect = self.layout['indirect_' + role]
        storage = address
        if indirect:
            address = int.from_bytes(self.read(storage, 8), 'little')
            if not address or address % target['alignment']:
                fail(self.record, 'invalid_indirect_map_pointer', 'invalid', address=address, role=role)
        return dict(address=address, storage_address=storage, type_address=target['address'],
                    indirect=indirect, status='not_decoded',
                    view_id=TypedView(address, target['address'], target['size'], 'map_slot').key)

    def group(self, address, *, small):
        if self.groups_visited >= self.work.limits.max_map_groups:
            raise ObjectLimit('map_groups_limit')
        self.groups_visited += 1
        self.work.take('members')
        if not address or address % 8:
            fail(self.record, 'unaligned_map_group', 'invalid', address=address)
        check_storage(self.record, address, self.layout['group_size'], self.allocations)
        controls = self.read(address, self.constants['control_bytes'])
        occupied = deleted = 0
        for slot, control in enumerate(controls):
            self.work.take('members')
            if control == self.constants['empty']:
                continue
            if control == self.constants['deleted'] and not small:
                deleted += 1
                continue
            if control & 128:
                self.record.issue('invalid_map_control', 'invalid', address=address+slot, control=control)
                continue
            occupied += 1
            value = self.record.value
            if len(value['entries']) >= self.work.limits.max_elements:
                raise ObjectLimit('map_elements_limit')
            start = address + self.constants['control_bytes'] + slot * self.layout['slot_size']
            try:
                key = self.component(start, 'key')
                elem = self.component(start + self.layout['element_offset'], 'element')
            except DecodeStop:
                continue
            index = len(value['entries'])
            entry = dict(index=index, group_address=address, slot=slot, control_address=address+slot,
                         control=control, key=key, value=elem)
            value['entries'].append(entry)
            value['enumerated_entries'] = len(value['entries'])
            for role, component in (('key', key), ('element', elem)):
                child(self.record, f'[{index}].'+('value' if role=='element' else role), component['address'],
                      self.layout[role], source_address=component['storage_address'], relationship='map_'+role,
                      basis='swiss_map_live_slot', work=self.work)
        return occupied, deleted

    def directory(self, head):
        length, depth, pointer = head['dirLen'], head['globalDepth'], head['dirPtr']
        if (not 0 <= depth < 63 or length != 1 << depth
                or head['globalShift'] != 64-depth or not pointer or pointer % 8):
            fail(self.record, 'invalid_map_directory', 'invalid')
        check_storage(self.record, pointer, length*8, self.allocations)
        seen, expected, actual = {}, {}, {}
        occupied = 0
        limit = min(length, self.work.limits.max_map_directory_entries)
        for index in range(limit):
            self.work.take('members')
            try:
                address = int.from_bytes(self.read(pointer+index*8, 8), 'little')
                actual[index] = address
                if index in expected and expected[index] != address:
                    fail(self.record, 'map_directory_alias_mismatch', 'invalid', index=index)
                if address not in seen:
                    seen[address] = None
                    table = self.structure(address, 'map_table')
                    repeat = 1 << (depth-table['localDepth']) if table['localDepth'] <= depth else 0
                    if (not repeat or table['index'] < 0 or table['index'] % repeat
                            or not table['index'] <= index < table['index']+repeat <= length):
                        fail(self.record, 'invalid_map_table_directory', 'invalid', address=address, index=index)
                    for slot in range(table['index'], min(table['index']+repeat, limit)):
                        if actual.get(slot, address) != address or expected.get(slot, address) != address:
                            fail(self.record, 'map_directory_alias_mismatch', 'invalid', index=slot)
                        expected[slot] = address
                    table['repeat'] = repeat
                    seen[address] = table
                    count = self.table(address, table)
                    occupied += count
                elif seen[address] is not None:
                    table = seen[address]
                    if not table['index'] <= index < table['index']+table['repeat']:
                        fail(self.record, 'map_table_alias_outside_directory_range', 'invalid', address=address, index=index)
            except DecodeStop:
                # Absent or malformed metadata in one table does not erase siblings.
                continue
        if length > self.work.limits.max_map_directory_entries:
            raise ObjectLimit('map_directory_entries_limit')
        return occupied

    def table(self, address, table):
        offset = self.profile.structs['map_table']['fields']['groups']['offset']
        groups = self.structure(address+offset, 'map_groups')
        count, capacity = groups['lengthMask']+1, table['capacity']
        if (not 1 <= count <= self.constants['max_table_capacity']//self.constants['group_slots']
                or count & (count-1) or capacity != count*self.constants['group_slots']
                or table['used'] > capacity*7//8 or table['growthLeft'] > capacity*7//8-table['used']
                or not groups['data'] or groups['data'] % 8):
            fail(self.record, 'invalid_map_table_capacity', 'invalid', address=address)
        check_storage(self.record, groups['data'], count*self.layout['group_size'], self.allocations)
        start, end = groups['data'], groups['data']+count*self.layout['group_size']
        position = bisect_left(self.group_ranges, (start,))
        if ((position and self.group_ranges[position-1][1] > start)
                or (position < len(self.group_ranges) and self.group_ranges[position][0] < end)):
            fail(self.record, 'overlapping_map_table_groups', 'invalid', address=address, start=start, end=end)
        self.group_ranges.insert(position, (start, end))
        row = dict(address=address, used=table['used'], capacity=capacity, index=table['index'],
                   local_depth=table['localDepth'], groups_address=groups['data'], group_count=count,
                   observed_entries=0, enumeration_complete=False)
        self.record.value['tables'].append(row)
        occupied = deleted = 0
        issues_before = len(self.record.issues)
        for i in range(count):
            try:
                live, tombs = self.group(groups['data']+i*self.layout['group_size'], small=False)
                occupied += live; deleted += tombs
                row['observed_entries'] = occupied
            except DecodeStop:
                continue
        if len(self.record.issues) == issues_before:
            if occupied != table['used']:
                self.record.issue('map_table_used_count_mismatch', address=address, declared=table['used'], observed=occupied)
            if deleted and not self.record.value['header']['tombstonePossible']:
                self.record.issue('map_unexpected_tombstones', address=address)
            if occupied+deleted+table['growthLeft'] != capacity*7//8:
                self.record.issue('map_growth_count_mismatch', address=address)
        row['enumeration_complete'] = len(self.record.issues) == issues_before
        return occupied

    def decode(self):
        if not self.constants or any(k not in self.profile.structs for k in ('map', 'map_table', 'map_groups')):
            fail(self.record, 'map_layout_unsupported', 'unsupported')
        pointer = int.from_bytes(self.read(self.view.address, 8), 'little')
        self.record.value = dict(map_address=pointer, nil=pointer==0, length=None, entries=[],
                                 tables=[],
                                 enumerated_entries=0, enumeration_complete=False,
                                 consistency='unproven', layout_profile=self.profile.id)
        if pointer == 0:
            self.record.value.update(length=0, enumeration_complete=True)
            return
        head = self.structure(pointer, 'map')
        self.record.value.update(length=head['used'], header=head)
        if head['writing']:
            fail(self.record, 'map_write_in_progress', writing=head['writing'])
        if head['tombstonePossible'] not in (0, 1):
            fail(self.record, 'invalid_map_tombstone_flag', 'invalid')
        self.layout = map_layout(self.record, self.types.get(self.view.type_address), self.types, self.constants)
        if head['dirLen']:
            observed = self.directory(head)
        else:
            if head['globalDepth'] != 0 or head['used'] > self.constants['group_slots']:
                fail(self.record, 'invalid_small_map_header', 'invalid')
            observed, _ = self.group(head['dirPtr'], small=True) if head['dirPtr'] else (0, 0)
        if self.record.status == 'valid' and observed != head['used']:
            self.record.issue('map_used_count_mismatch', declared=head['used'], observed=observed)
        self.record.value['enumeration_complete'] = self.record.status == 'valid'


def decode_map(memory, view, **kwargs):
    MapDecoder(memory, view, **kwargs).decode()


def link_map_values(records, edges):
    """Resolve existing views without recursive copies, reads or new traversal."""
    from collections import defaultdict, deque
    parents = defaultdict(set)
    maps = [r for r in records.values() if r.kind == 'map' and isinstance(r.value, dict)]
    incomplete = {key for key, record in records.items() if record.status != 'valid'}
    for edge in edges:
        if edge.target is not None:
            parents[edge.target].add(edge.source)
        if edge.target not in records or edge.status in ('unresolved', 'limited'):
            incomplete.add(edge.source)
    pending = deque(incomplete)
    while pending:
        key = pending.popleft()
        for owner in parents[key]:
            if owner not in incomplete:
                incomplete.add(owner)
                pending.append(owner)
    for record in maps:
        if any(entry[role]['view_id'] not in records or entry[role]['view_id'] in incomplete
               for entry in record.value['entries'] for role in ('key', 'value')):
            record.issue('map_entry_values_partial')
    composite = {'struct', 'array', 'slice', 'map', 'interface', 'func'}
    for record in maps:
        for entry in record.value['entries']:
            for role in ('key', 'value'):
                component = entry[role]
                target = records.get(component['view_id'])
                component['view_status'] = target.status if target else 'unavailable'
                component['status'] = ('partial' if target.status == 'valid' and target.id in incomplete
                                       else target.status) if target else 'unavailable'
                if target:
                    component['kind'] = target.kind
                    if target.kind not in composite:
                        component['decoded_value'] = target.value
    return incomplete
