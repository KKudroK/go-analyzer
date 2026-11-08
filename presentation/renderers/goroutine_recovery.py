def render_text(report):
    lines=[f'Goroutines: {len(report.goroutines)}; complete={report.complete}',
           f'profile={report.profile}; consistency=unproven',
           f'census={report.enumeration_complete}; contexts={report.context_complete}; unwind={report.unwind_complete}']
    for g in report.goroutines:
        c=g.context
        lines.append(f'goid={g.goid} g={g.address:#x} state={g.state} status={g.status}')
        if c:
            lines.append(f'  context={c.source}/{c.status} pc={hex(c.raw_pc) if c.raw_pc is not None else "unknown"} sp={hex(c.sp) if c.sp is not None else "unknown"}')
            for f in g.frames:
                lines.append(f'  #{f.index} {f.raw_pc:#x} {(f.function or {}).get("name") or "<unknown>"} sp={f.sp:#x}')
            if c.reason or c.stop_reason:lines.append(f'  reason={c.reason or c.stop_reason}')
    for reason in report.issues:lines.append(f'issue: {reason}')
    return '\n'.join(lines)
