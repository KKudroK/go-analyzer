"""Address lookup must not turn a rounded allocation into a logical object."""
from bisect import bisect_left
from .models import TypedView


class AllocationIndex:
    def __init__(self, heap_report):
        self.slots = sorted(heap_report.slots, key=lambda s: s.allocation_base)
        self.starts = [s.allocation_base for s in self.slots]
        self.ends = []
        end = 0
        for s in self.slots:
            end = max(end, s.allocation_base + s.allocation_size)
            self.ends.append(end)
        spans = sorted((s.start, s.end) for s in heap_report.spans
                       if s.start is not None and s.end is not None and s.state == 'inuse')
        self.span_starts, self.span_ends = [], []
        end = 0
        for start, stop in spans:
            self.span_starts.append(start)
            end = max(end, stop)
            self.span_ends.append(end)

    def locate_target(self, address, size=0):
        if address < 0 or size < 0 or address >= 1 << 64 or address + size > 1 << 64:
            return dict(status='invalid_address')
        matches = []
        # A valid start alone cannot authorize bytes that enter another owner.
        end = address + max(size, 1)
        i = bisect_left(self.starts, end) - 1
        while i >= 0 and self.ends[i] > address:
            s = self.slots[i]
            if address < s.allocation_base + s.allocation_size and s.allocation_base < end:
                matches.append(s)
                if len(matches) > 1:
                    return dict(status='ambiguous')
            i -= 1
        if not matches:
            i = bisect_left(self.span_starts, end) - 1
            return dict(status='unknown_heap' if i >= 0 and self.span_ends[i] > address else 'unclassified')
        s = matches[0]
        p = s.payload_base
        region = 'unknown' if p is None else 'header' if address < p else 'payload'
        result = dict(status=s.occupancy, region=region, allocation_base=s.allocation_base,
                      allocation_size=s.allocation_size, payload_base=p, payload_size=s.payload_size,
                      slot_offset=address-s.allocation_base,
                      payload_offset=address-p if p is not None else None,
                      initialization=s.initialization, consistency=s.consistency,
                      object_kind=s.object_kind)
        if s.occupancy == 'occupied' and (p is None or s.payload_size is None):
            result['status'] = 'unknown_payload'
        elif s.occupancy == 'occupied' and (address < p or address + size > p + s.payload_size):
            result['status'] = 'outside_payload'
        return result


class TypeIndex:
    def __init__(self, records):
        self.records = {}
        self.conflicts = set()
        self.references = {}
        for t in records:
            address = t['address']
            if address in self.records and self.records[address] != t:
                self.conflicts.add(address)
            self.records[address] = t
            by_role = {}
            for ref in t.get('references', []):
                role = ref['role']
                by_role[role] = ref if role not in by_role else None
            self.references[address] = by_role

    def get(self, address):
        t = self.records.get(address)
        return t if t and address not in self.conflicts and t.get('base_status') == 'valid' else None

    def target(self, node, role):
        ref = self.references.get(node['address'], {}).get(role)
        return self.get(ref['address']) if ref and ref['status'] == 'valid' else None


def seed_views(heap_report, types):
    result = []
    allocations = AllocationIndex(heap_report)
    for s in heap_report.slots:
        t = types.get(s.type_address)
        if (not t or s.type_basis not in ('malloc_header', 'largeType')
                or s.occupancy != 'occupied' or s.initialization not in ('bitmap', 'scan_frontier')
                or s.payload_base is None or s.payload_size is None):
            continue
        if (0 < t['size'] <= s.payload_size and s.payload_base % t['alignment'] == 0
                and allocations.locate_target(s.payload_base, t['size'])['status'] == 'occupied'):
            result.append(TypedView(s.payload_base, s.type_address, t['size'], s.type_basis))
    return result
