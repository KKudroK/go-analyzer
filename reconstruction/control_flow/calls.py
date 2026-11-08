"""Address ownership and call evidence, without indirect-target guessing."""
from bisect import bisect_right
from collections import defaultdict
from reconstruction.code_recovery.extract import REJECTED_ANCHORS
from .models import CallSite, GraphLimitExceeded


class FunctionIndex:
    """Sweep intervals once, then query in logarithmic time, including overlaps."""
    def __init__(self, function_reports):
        events = defaultdict(list)
        self.functions = {}
        for report in function_reports:
            for fn in report.records:
                key = (report.module_address, fn['index'])
                self.functions[key] = fn
                for lo, hi in fn.get('code_ranges', []):
                    if type(lo) is int and type(hi) is int and 0 <= lo < hi <= 1 << 64:
                        events[lo].append((key, 1))
                        events[hi].append((key, -1))
        self.starts, self.segments = [], []
        active, previous = {}, None
        for address in sorted(events):
            if previous is not None and previous < address and active:
                self.starts.append(previous)
                self.segments.append((address, next(iter(active)) if len(active) == 1 else None))
            for key, delta in events[address]:
                active[key] = active.get(key, 0) + delta
                if not active[key]:
                    del active[key]
            previous = address

    def lookup(self, address):
        j = bisect_right(self.starts, address)-1
        if j < 0 or address >= self.segments[j][0]:
            return None, 'unknown_function_owner'
        key = self.segments[j][1]
        if key is None:
            return None, 'ambiguous_function_owner'
        fn = self.functions[key]
        if (any(i.get('code') in REJECTED_ANCHORS for i in fn.get('issues', []))
                or fn.get('metadata') is not None
                and fn['metadata'].get('entry_offset') != fn.get('entry_offset')):
            return None, 'rejected_function_owner'
        return dict(module_address=key[0], index=key[1], name=fn.get('name'),
                    entry_pc=fn['entry_pc'], anchor_basis='consistent' if fn.get('metadata') else 'ftab_only'), None


class InstructionIndex:
    def __init__(self, flow):
        self.by_address = {i.address:i for i in flow.instructions}
        self.starts = sorted(self.by_address)

    def boundary(self, address):
        if address in self.by_address:
            return 'verified'
        j = bisect_right(self.starts, address)-1
        if j >= 0 and address < self.by_address[self.starts[j]].end:
            return 'inside_instruction'
        return 'not_decoded'


def resolve_calls(flows, function_index, *, budget):
    result = []
    decoded = {flow.key:InstructionIndex(flow) for flow in flows if flow.anchor_status != 'rejected'}
    for flow in flows:
        index = decoded.get(flow.key)
        if index is None:
            continue
        external = {e.instruction:e for e in flow.edges
                    if e.kind in ('jump', 'taken') and e.status != 'resolved'}
        reachable = {a for b in flow.blocks for a in b.instructions}
        try:
            for ins in flow.instructions:
                if ins.address not in reachable or ins.control != 'call' and ins.address not in external:
                    continue
                budget.take('calls')
                kind = ('call' if ins.control == 'call' else 'external_conditional_jump'
                        if ins.control == 'conditional' else 'external_jump')
                form = 'direct' if ins.target is not None else 'indirect'
                owner,reason = (function_index.lookup(ins.target) if ins.target is not None
                                else (None,'indirect_target'))
                status = ('resolved' if owner else 'conflict' if reason in
                          ('ambiguous_function_owner','rejected_function_owner') else 'unresolved')
                boundary, target_kind, offset = 'unknown', None, None
                if owner:
                    offset = ins.target - owner['entry_pc']
                    target_kind = 'entry' if offset == 0 else 'interior'
                    target_index = decoded.get((owner['module_address'], owner['index']))
                    boundary = target_index.boundary(ins.target) if target_index else 'not_decoded'
                    if boundary == 'inside_instruction':
                        status,reason = 'conflict','target_inside_instruction'
                    if kind == 'external_jump' and target_kind == 'entry':
                        kind = 'tail_call_candidate'
                edge = external.get(ins.address)
                # Preserve local missing-byte and instruction-middle conflicts;
                # an owner is not a substitute for an intrafunction boundary.
                if edge and edge.status == 'external' and status == 'resolved':
                    edge.status,edge.reason = 'external_resolved','unique_function_owner'
                elif edge and edge.status == 'conflict':
                    status,reason = edge.status,edge.reason
                result.append(CallSite(list(flow.key), ins.address, kind, form, ins.target,
                    ins.operands[0] if ins.operands else None, owner, target_kind, offset, boundary,
                    ins.end if ins.control == 'call' else None, status, reason))
        except GraphLimitExceeded as exc:
            flow.issues.append(str(exc))
            flow.processing_complete = False
        flow.cfg_closed = (flow.processing_complete and bool(flow.blocks)
                           and all(e.status in ('resolved','external_resolved') for e in flow.edges))
    return result
