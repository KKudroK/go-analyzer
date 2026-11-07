import json


def render_text(report):
    lines = [f'Object/context analysis: {"complete" if report.complete else "partial"}',
             f'allocations={len(report.allocations)} typed_views={len(report.views)} '
             f'edges={len(report.edges)} context_candidates={len(report.context_links)}']
    for link in report.context_links:
        function = (link.frame.get('function') or {}).get('name', '<unknown>')
        lines.append(f'Goroutine {link.goid} / frame {link.frame_index} / {function}')
        lines.append(f'  stack {link.stack_address:#x} -> {link.target_address:#x} [{link.basis}]')
        lines.append('  source: ' + json.dumps(link.frame['source'], ensure_ascii=True))
        for target in link.target_views:
            lines.append(f'  view {target["view_id"]} +{target["offset"]:#x} '
                         f'{target["type_name"]} [{target["status"]}]')
    outgoing = {}
    for edge in report.edges:
        outgoing.setdefault(edge.source, []).append(edge)
    for record in report.views:
        lines.append(f'{record.view.address:#x}: {record.type_name or record.kind} '
                     f'[{record.status}] view={record.id}')
        if record.value is not None:
            lines.append('  ' + json.dumps(record.value, ensure_ascii=True, allow_nan=False))
        for edge in outgoing.get(record.id, []):
            lines.append(f'  {edge.path} -> {edge.target_address:#x} '
                         f'[{edge.basis}; {edge.status}] view={edge.target or "unknown"}')
        for issue in record.issues:
            lines.append('  issue: ' + json.dumps(issue, ensure_ascii=True))
    lines.append('completion: ' + json.dumps(report.completion))
    for issue in report.issues:
        lines.append('issue: ' + str(issue))
    return '\n'.join(lines)
