"""A decoded target cannot turn a coincidental stack integer into a pointer."""
from bisect import bisect_right
from itertools import accumulate
from .models import ContextReference, ObjectLimit


def link_contexts(goroutine_report, heap_report, candidates, graph, *, allocations, work):
    views, edges = graph
    ordered = sorted(views, key=lambda r: r.view.address)
    starts = [record.view.address for record in ordered]
    ends = list(accumulate((max(0, record.view.address + max(record.view.extent, 1))
                             for record in ordered), max))
    frames = {(g.address, f.index): (g, f) for g in goroutine_report.goroutines for f in g.frames}
    result = []
    for c in candidates:
        pair = frames.get((c.goroutine_address, c.frame_index))
        if pair is None:
            continue
        g, frame = pair
        if (frame.status != 'valid' or frame.frame_end is None or
                not frame.sp <= c.stack_address < frame.frame_end or c.stack_address == frame.return_slot):
            continue
        try:
            work.take('edges')
            matches = []
            i = bisect_right(starts, c.target_address) - 1
            while i >= 0 and ends[i] > c.target_address:
                r = ordered[i]
                if c.target_address < r.view.address + max(r.view.extent, 1):
                    work.take('members')
                    matches.append(dict(view_id=r.id, offset=c.target_address-r.view.address,
                                        type_name=r.type_name, status=r.status))
                i -= 1
            result.append(ContextReference(g.address, g.goid, frame.index, c.stack_address,
                c.target_address, dict(raw_pc=frame.raw_pc, symbol_pc=frame.symbol_pc,
                    sp=frame.sp, frame_end=frame.frame_end, function=frame.function, source=frame.source),
                allocations.locate_target(c.target_address), matches))
        except ObjectLimit:
            break
    return result
