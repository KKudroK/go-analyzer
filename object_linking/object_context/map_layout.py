"""Validate the recovered MapType before using its variable slot geometry."""
from .values import fail


def map_layout(record, node, types, constants):
    detail = node.get('details', {})
    key, elem, group = (types.target(node, role) for role in ('key', 'element', 'group'))
    names = ('group_size', 'slot_size', 'element_offset', 'flags')
    if node.get('details_status') != 'valid' or not all((key, elem, group)) or not all(n in detail for n in names):
        fail(record, 'map_type_layout_unresolved')
    size, stride, offset, flags = (detail[n] for n in names)
    if any(type(x) is not int or x < 0 for x in (size, stride, offset, flags)) or flags & ~15:
        fail(record, 'invalid_map_type_layout', 'invalid')
    indirect_key = bool(flags & constants['indirect_key'])
    indirect_elem = bool(flags & constants['indirect_element'])
    if (indirect_key != (key['size'] > constants['max_inline_bytes'])
            or indirect_elem != (elem['size'] > constants['max_inline_bytes'])):
        fail(record, 'map_indirection_size_mismatch', 'invalid')
    ks, ka = (8, 8) if indirect_key else (key['size'], key['alignment'])
    es, ea = (8, 8) if indirect_elem else (elem['size'], elem['alignment'])
    def align(n, a): return (n + a - 1) // a * a
    expected_offset = align(ks, ea)
    # Go gives a nonempty struct's final zero-sized field addressable padding.
    end = expected_offset + es + int(es == 0 and expected_offset > 0)
    expected_stride = align(end, max(ka, ea))
    slots_size = constants['group_slots'] * expected_stride
    expected_size = align(constants['control_bytes'] + slots_size + int(slots_size == 0), 8)
    if (group['kind'] != 'struct' or group['size'] != size or size != expected_size
            or stride != expected_stride or offset != expected_offset):
        fail(record, 'invalid_map_type_geometry', 'invalid')
    return dict(key=key, element=elem, group_size=size, slot_size=stride,
                element_offset=offset, indirect_key=indirect_key, indirect_element=indirect_elem)
