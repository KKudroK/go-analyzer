"""Entry-reachable basic blocks; missing boundaries never become edges."""
from bisect import bisect_right
from collections import deque
from .models import BasicBlock, ControlEdge, FunctionFlow, GraphLimitExceeded


def build_cfg(function_code, instructions, *, budget):
    code = function_code.code
    evidence = code.to_dict(include_bytes=False)
    evidence.update(decode_complete=function_code.decoded.decode_complete,
                    decode_reason=function_code.decoded.reason,
                    undecoded=[{k:v for k,v in r.items() if k != 'bytes_hex'}
                               for r in function_code.decoded.undecoded],
                    annotation_complete=function_code.annotation_complete,
                    pc_metadata=function_code.pc_metadata)
    if function_code.decoded.traversal is not None:
        evidence['traversal'] = function_code.decoded.traversal
    result = FunctionFlow(evidence['function'], code.anchor_status, instructions.instructions,
                          function_code.annotations, evidence, structured_complete=instructions.complete,
                          issues=list(instructions.issues))
    by_address = {i.address:i for i in instructions.instructions}
    starts = sorted(by_address)
    entry = code.function.get('entry_pc')
    ranges = code.function.get('code_ranges', [])
    decode_conflicts = {p['pc']: p['reason'] for p in (evidence.get('traversal') or {}).get('problems', [])
                       if p['reason'] in ('target_inside_instruction', 'overlapping_instruction')}
    if code.anchor_status == 'rejected' or entry not in by_address:
        result.issues.append('no_valid_entry_instruction')
        result.unreachable_instructions = starts
        return result

    def classify(target):
        if target is None:
            return 'unresolved', 'indirect_target'
        if target in by_address:
            return 'resolved', None
        j = bisect_right(starts, target)-1
        if j >= 0 and target < by_address[starts[j]].end:
            return 'conflict', 'target_inside_instruction'
        if target in decode_conflicts:
            return 'conflict', decode_conflicts[target]
        if any(a <= target < b for a,b in ranges):
            return 'unresolved', 'target_not_decoded'
        return 'external', 'outside_function'

    def successors(ins):
        if ins.control in ('return', 'trap'):
            return []
        if ins.control == 'unsupported':
            return [('unsupported', None, 'unsupported', ins.reason, None)]
        pairs = ([('taken', ins.target), ('fallthrough', ins.end)] if ins.control == 'conditional'
                 else [('jump', ins.target)] if ins.control == 'jump'
                 else [('may_return', ins.end)] if ins.control == 'call'
                 else [('fallthrough', ins.end)])
        return [(kind, target, *classify(target), ins.mnemonic if kind == 'taken' else None)
                for kind,target in pairs]

    leaders, visited, queue = set(), set(), deque()
    limited = False

    def record_limit(exc, pc):
        nonlocal limited
        limited = True
        if str(exc) not in result.issues:
            result.issues.append(str(exc))
        event = dict(exc.event or dict(stage='cfg', reason=str(exc)), pc=pc)
        result.budget_events.append(event)

    def lead(address):
        if address in leaders:
            return
        try:
            budget.take('blocks')
        except GraphLimitExceeded as exc:
            record_limit(exc, address)
            result.unexplored_targets.append(dict(pc=address, target=address,
                                                  kind='block_entry', reason=str(exc)))
            return
        leaders.add(address)
        queue.append(address)

    lead(entry)
    while queue:
        address = queue.popleft()
        while address not in visited:
            ins = by_address[address]
            visited.add(address)
            links = successors(ins)
            if ins.control != 'sequential':
                for _,target,status,_,_ in links:
                    if status == 'resolved':
                        lead(target)
                break
            if not links or links[0][2] != 'resolved':
                break
            address = ins.end

    # All leaders are known before materialization, so a backward target splits
    # an earlier linear run without duplicated instructions or rewriting blocks.
    owner = {}
    for start in sorted(leaders):
        if start not in visited:
            continue
        ids, address = [], start
        while address in visited:
            ins = by_address[address]
            ids.append(address)
            owner[address] = start
            if ins.control != 'sequential' or ins.end in leaders or ins.end not in visited:
                break
            address = ins.end
        result.blocks.append(BasicBlock(start, ins.end, ids, ins.control))
    block_starts = {b.start for b in result.blocks}
    edge_limit = None
    for block in result.blocks:
        ins = by_address[block.instructions[-1]]
        for kind,target,status,reason,condition in successors(ins):
            if edge_limit is None:
                try:
                    budget.take('edges')
                except GraphLimitExceeded as exc:
                    record_limit(exc, ins.address)
                    edge_limit = str(exc)
            if edge_limit is not None:
                result.unexplored_targets.append(dict(pc=ins.address, target=target,
                    kind=kind, source_block=block.start, reason=edge_limit))
                continue
            # A containing block is insufficient: a refused backward leader
            # may be inside it, but jumping to its start changes control flow.
            destination = target if status == 'resolved' and target in block_starts else None
            if status == 'resolved' and destination is None:
                status,reason = 'unresolved','block_limit'
            result.edges.append(ControlEdge(block.start, ins.address, kind, target,
                                            destination, status, reason, condition))
    remaining = [a for a in starts if a not in owner]
    if limited:
        result.unexplored_instructions = remaining
    else:
        result.unreachable_instructions = remaining
    result.processing_complete = instructions.complete and not limited
    result.cfg_closed = (result.processing_complete and bool(result.blocks)
                         and all(e.status == 'resolved' for e in result.edges))
    return result
