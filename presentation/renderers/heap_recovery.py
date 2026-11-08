def render_text(report):
    counts={state:sum(s.occupancy==state for s in report.slots) for state in ('occupied','free','unknown')}
    lines=[f'Heap: spans={len(report.spans)} slots={len(report.slots)} complete={report.complete}',
        f'profile={report.profile}; consistency=unproven',
        ' '.join(f'{k}={v}' for k,v in counts.items()),
        f'census={report.enumeration_complete}; allocation={report.allocation_complete}; payload={report.payload_complete}',
        f'typed={sum(s.type_address is not None for s in report.slots)} pointer_candidates={len(report.pointer_candidates)}']
    for s in report.spans:
        lines.append(f'span={s.address:#x} state={s.state} start={hex(s.start) if s.start is not None else "unknown"} slots={s.fields.get("nelems")} status={s.status}/{s.allocation_status}')
    for reason in report.issues:lines.append(f'issue: {reason}')
    return '\n'.join(lines)
