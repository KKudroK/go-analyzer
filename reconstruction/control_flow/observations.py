"""Snapshot markers are observations, never a history of traversed edges."""
from collections import defaultdict
from types import SimpleNamespace
from .calls import FunctionIndex, InstructionIndex
from .models import PCObservation, GraphLimitExceeded


def attach_contexts(flows, goroutine_report, *, budget):
    result = []
    by_key = {f.key:f for f in flows}
    decoded = {f.key:InstructionIndex(f) for f in flows}
    owners, endings = {}, {}
    for f in flows:
        owners[f.key] = {a:b.start for b in f.blocks for a in b.instructions}
        end = defaultdict(list)
        for ins in f.instructions:
            if ins.control == 'call':
                end[ins.end].append(ins.address)
        endings[f.key] = end
    catalog = FunctionIndex([SimpleNamespace(module_address=f.module_address, records=[f.function]) for f in flows])
    try:
        for g in goroutine_report.goroutines:
            context = g.context
            if context and context.status == 'not_applicable':
                continue
            # A recoverable top context is useful even when unwinding produced no frame.
            frames = g.frames or [None]
            for ordinal, frame in enumerate(frames):
                budget.take('observations')
                pc = frame.raw_pc if frame else context.raw_pc if context else None
                kind = frame.pc_kind if frame else context.pc_kind if context else None
                source = context.source if context else 'none'
                meaning = ('stack_return' if ordinal else 'hardware_pc' if source == 'registers'
                           and kind == 'instruction' else 'saved_resume')
                if ordinal:
                    previous = frames[ordinal-1]
                    origin = dict(previous_frame_index=previous.index, return_slot=previous.return_slot,
                                  return_pc=previous.return_pc, read=previous.evidence)
                else:
                    origin = context.evidence if context else {}
                row = PCObservation(g.address, g.goid, g.state, frame.index if frame else 0,
                    source, context.tid if context and not ordinal else None, pc,
                    frame.symbol_pc if frame else pc, kind, frame.sp if frame else context.sp if context else None,
                    meaning, origin, source_status=dict(g=g.status, frame=frame.status if frame else None,
                    context=context.status if context else None, unwind=context.unwind_status if context else None,
                    stop_reason=context.stop_reason if context else None))
                result.append(row)
                if pc is None or context is None or context.status != 'valid':
                    row.reason = context.reason if context else 'missing_context'
                    continue
                fn = frame.function if frame else None
                if fn and 'module_address' in fn and 'index' in fn:
                    key = (fn['module_address'], fn['index'])
                else:
                    owner, reason = catalog.lookup(pc)
                    key = (owner['module_address'], owner['index']) if owner else None
                    if reason == 'ambiguous_function_owner':
                        row.status, row.reason = 'conflict', reason
                        continue
                    if owner is None:
                        row.reason = reason
                        continue
                row.function = list(key) if key is not None else None
                flow = by_key.get(key)
                if flow is None:
                    row.status, row.reason = 'not_selected', 'outside_selected_functions'
                    continue
                if flow.anchor_status == 'rejected':
                    row.reason = 'anchor_rejected'
                    continue
                index = decoded[key]
                boundary = index.boundary(pc)
                if boundary == 'verified':
                    row.instruction = pc
                    row.block = owners[key].get(pc)
                if kind == 'instruction':
                    row.status = ('matched' if row.block is not None else 'decoded_not_entry_reached'
                                  if row.instruction is not None else 'conflict' if boundary == 'inside_instruction'
                                  else 'unavailable')
                    row.reason = None if row.instruction is not None else boundary
                elif kind == 'return':
                    calls = endings[key].get(pc, [])
                    if len(calls) == 1:
                        row.call_site = calls[0]
                        row.status = 'matched' if calls[0] in owners[key] else 'decoded_not_entry_reached'
                    elif len(calls) > 1:
                        row.status, row.reason = 'conflict', 'ambiguous_ending_call'
                    else:
                        row.status, row.reason = 'unresolved_call_site', 'no_call_ending_at_return_pc'
                else:
                    row.reason = 'unsupported_pc_kind'
    except GraphLimitExceeded:
        # The caller retains the shared budget's explicit stop reason.
        pass
    return result
