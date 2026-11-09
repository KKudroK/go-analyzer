"""Decode known successors from captured bytes; never infer a restart in a hole."""
from bisect import bisect_right
from collections import deque

from reconstruction.code_recovery.models import DecodedCode
from .models import GraphLimitExceeded, InstructionSet


def _window(code, starts, address):
    """At most one amd64 instruction, joining only adjacent captured fragments."""
    index = bisect_right(starts, address) - 1
    raw, provenance = bytearray(), []
    cursor = address
    while 0 <= index < len(code.fragments) and len(raw) < 15:
        fragment = code.fragments[index]
        offset = cursor - fragment.address
        if not 0 <= offset < len(fragment.data):
            break
        size = min(15 - len(raw), len(fragment.data) - offset)
        raw.extend(fragment.data[offset:offset + size])
        provenance.append(dict(fragment_index=index, offset=offset, size=size,
                               file_offset=fragment.file_offset + offset))
        cursor += size
        index += 1
    return bytes(raw), provenance


def _undecoded(code, decoded):
    """Retain all captured bytes that were not visited, without calling them code."""
    rows = decoded.instructions
    starts = [r['address'] for r in rows]
    problems = {p['pc']: p['reason'] for p in decoded.traversal['problems']}
    for index, fragment in enumerate(code.fragments):
        cursor, end = fragment.address, fragment.address + len(fragment.data)
        at = max(0, bisect_right(starts, cursor) - 1)
        intervals = []
        while at < len(rows) and rows[at]['address'] < end:
            row = rows[at]
            if cursor < row['address']:
                intervals.append((cursor, row['address']))
            cursor = max(cursor, row['address'] + row['size'])
            at += 1
        if cursor < end:
            intervals.append((cursor, end))
        for start, stop in intervals:
            offset = start - fragment.address
            decoded.undecoded.append(dict(start=start, end=stop,
                bytes_hex=fragment.data[offset:stop-fragment.address].hex(),
                reason=problems.get(start, 'not_visited'), fragment_index=index,
                file_offset=fragment.file_offset + offset))


def decode_reachable_function(code, *, decoder, code_budget, graph_budget):
    """Return raw and structured records from the same bounded decode pass.

    decode_complete still measures the whole declared byte range. Traversal
    completion only means known in-function successors were processed; CFG
    separately records external, indirect and unsupported control transfers.
    """
    decoded, structured = DecodedCode(), InstructionSet()
    problems = []
    decoded.traversal = dict(mode='entry_reachable', complete=False, problems=problems)
    entry = code.function.get('entry_pc')
    ranges = code.function.get('code_ranges', [])
    starts = [f.address for f in code.fragments]
    queue, scheduled, owned, records = deque(), set(), {}, {}

    def problem(pc, reason, **details):
        problems.append(dict(pc=pc, reason=reason, **details))

    def schedule(pc, *, next_instruction=False):
        if pc is None or pc in scheduled or not any(a <= pc < b for a, b in ranges):
            return
        scheduled.add(pc)
        (queue.appendleft if next_instruction else queue.append)(pc)

    if code.anchor_status == 'rejected':
        problem(entry, 'anchor_rejected')
    else:
        schedule(entry)
        if not queue:
            problem(entry, 'missing_entry_bytes')
    while queue:
        pc = queue.popleft()
        if pc in owned:
            if owned[pc] != pc:
                problem(pc, 'target_inside_instruction', instruction_pc=owned[pc])
            continue
        if (len(records) >= code_budget.limits.max_instructions_per_function
                or code_budget.instructions >= code_budget.limits.max_instructions):
            for pending in (pc, *queue):
                problem(pending, 'instruction_limit')
            break
        raw, provenance = _window(code, starts, pc)
        if not raw:
            limited = any(r['start'] <= pc < r['end'] for r in code.unprocessed)
            problem(pc, 'code_byte_limit' if limited else
                    'missing_entry_bytes' if pc == entry else 'missing_code')
            continue
        try:
            graph_budget.take('detail_instructions')
        except GraphLimitExceeded as exc:
            for pending in (pc, *queue):
                problem(pending, str(exc))
            break
        insn = decoder.decode(raw, pc)
        if insn is None:
            problem(pc, 'decode_stopped', available_bytes=len(raw))
            continue
        if insn.address != pc or not 1 <= insn.size <= len(raw) or bytes(insn.bytes) != raw[:insn.size]:
            problem(pc, 'detail_decoder_disagreement')
            continue
        conflict = next((owned[a] for a in range(pc, pc + insn.size) if a in owned), None)
        if conflict is not None:
            problem(pc, 'overlapping_instruction', instruction_pc=conflict)
            continue
        remaining, proof = insn.size, []
        for fragment in provenance:
            size = min(remaining, fragment['size'])
            proof.append(dict(fragment, size=size))
            remaining -= size
            if not remaining:
                break
        row = dict(address=pc, size=insn.size, bytes_hex=bytes(insn.bytes).hex(),
                   mnemonic=insn.mnemonic, op_str=insn.op_str, provenance=proof)
        instruction = decoder.describe(insn, row)
        records[pc] = (row, instruction)
        for address in range(pc, instruction.end):
            owned[address] = pc
        code_budget.instructions += 1
        decoded.decoded_bytes += insn.size
        if instruction.control in ('jump', 'conditional'):
            schedule(instruction.target)
        # Preserve fallthrough boundaries first when a branch points into them.
        if instruction.control in ('sequential', 'conditional', 'call'):
            schedule(instruction.end, next_instruction=True)
    for pc in sorted(records):
        row, instruction = records[pc]
        decoded.instructions.append(row)
        structured.instructions.append(instruction)
    decoded.traversal['complete'] = bool(records) and not problems
    decoded.decode_complete = (code.extraction_complete and not problems
                               and decoded.decoded_bytes == code.requested_bytes)
    decoded.reason = problems[0]['reason'] if problems else None
    structured.complete = decoded.traversal['complete']
    structured.issues = list(dict.fromkeys(p['reason'] for p in problems))
    _undecoded(code, decoded)
    return decoded, structured
