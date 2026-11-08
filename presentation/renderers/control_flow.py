"""Compact CFG text; full instruction evidence is available as JSON."""
from collections import defaultdict


def _address(address):
    return '?' if address is None else f'0x{address:x}'


def write_text(report, stream):
    if report.analysis_scope is not None:
        from presentation.renderers.analysis_scope import write_text as write_scope
        write_scope(report.analysis_scope,stream)
    calls, observations = defaultdict(list), defaultdict(list)
    for c in report.calls:
        calls[tuple(c.caller)].append(c)
    for o in report.observations:
        observations[tuple(o.function) if o.function is not None else None].append(o)
    print('CFG: 가능한 제어 흐름 / 관측 PC: 수집 시점의 위치',file=stream)
    for flow in report.functions:
        fn = flow.function
        print(f"\n{fn.get('name') or '<이름 미복원>'} ({_address(fn.get('entry_pc'))}) "
              f"module={_address(flow.module_address)} index={fn['index']}",file=stream)
        print(f'  processing={flow.processing_complete} cfg_closed={flow.cfg_closed}',file=stream)
        edges = defaultdict(list)
        for e in flow.edges:
            edges[e.source_block].append(e)
        for b in flow.blocks:
            print(f'  block {_address(b.start)}..{_address(b.end)} [{b.terminator}]',file=stream)
            for e in edges[b.start]:
                print(f'    {e.kind} -> {_address(e.target)} [{e.status}] {e.reason or ""}'.rstrip(),file=stream)
        for c in calls[flow.key]:
            target = (c.callee.get('name') or '<이름 미복원>') if c.callee else '?'
            offset = f" +0x{c.target_offset:x}" if c.target_offset else ''
            print(f'  {c.kind} {_address(c.address)} -> {_address(c.target)} {target}{offset} [{c.status}]',file=stream)
        for o in observations[flow.key]:
            print(f'  G{o.goid} frame={o.frame_index} {o.meaning} PC={_address(o.raw_pc)} '
                  f'block={_address(o.block)} call={_address(o.call_site)} [{o.status}]',file=stream)
        if flow.issues:
            print('  issues: '+', '.join(flow.issues),file=stream)
    print(f'\ncomplete={report.complete} observations={report.completion["observations"]}',file=stream)
