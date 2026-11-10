"""Application code summaries projected from existing CFG and call evidence.

A branch arm follows only single-successor blocks up to the next salient event.
This is a static path witness, not control dependence or proof of execution.
No expressions, argument values or error semantics are inferred here.
"""
from collections import defaultdict


_HELPERS = {'runtime.morestack', 'runtime.morestack_noctxt',
            *(f'runtime.gcWriteBarrier{i}' for i in range(1, 9))}


def _ref(file, pointer):
    return dict(file=file, pointer=pointer)


def _code_lines(pseudo):
    """Use statement identity, not the union of a line's dependency PCs."""
    calls, conditions = {}, {}
    if not pseudo or pseudo.get('mode') != 'go_like':
        return calls, conditions
    text = (pseudo.get('text') or '').splitlines()
    nodes = {n['id']: n for n in pseudo.get('nodes', [])}
    for i, row in enumerate(pseudo.get('line_map', [])):
        line = row.get('line')
        if type(line) is not int or not 1 <= line <= len(text):
            continue
        excerpt = dict(line=line, text=text[line - 1].strip(),
                       file='pseudocode.go.txt', source=_ref('source_map.json', f'/line_map/{i}'))
        node = nodes.get(row.get('node'), {})
        if node.get('kind') == 'call':
            calls.setdefault(node.get('data', {}).get('pc'), excerpt)
        if excerpt['text'].startswith('if '):
            for edge in row.get('source_edges', []):
                conditions.setdefault(('edge', edge), excerpt)
            # Structured if regions identify their originating block rather
            # than an individual edge. Dependency PCs are not ownership.
            for origin in row.get('origins', []):
                if 'block' in origin:
                    conditions.setdefault(('block', origin['block']), excerpt)
    return calls, conditions


def _call_group(call, categories):
    callee = call.get('callee') or {}
    if call.get('status') != 'resolved' or call.get('target_kind') != 'entry':
        return 'unresolved'
    if call.get('kind') == 'call' and categories.get((callee.get('module_address'), callee.get('index'))) == 'runtime':
        if callee.get('name') in _HELPERS:
            return 'runtime_helper'
        if callee.get('name') == 'runtime.gopanic':
            return 'panic'
    return 'primary'


def summarize_code(cfg, pseudo, calls, categories, *, max_steps=20_000):
    result = dict(status='unavailable', scope='static_cfg_projection_not_execution_trace',
                  calls=[], branches=[], returns=[], boundaries=[], issues=[])
    cfg = cfg or {}
    blocks = {b['start']: b for b in cfg.get('blocks', [])}
    owner = {pc: b['start'] for b in blocks.values() for pc in b.get('instructions', [])}
    instructions = {r['address']: (i, r) for i, r in enumerate(cfg.get('instructions', []))}
    edges = cfg.get('edges', [])
    outgoing = defaultdict(list)
    events = defaultdict(list)
    external = {}
    call_code, conditions = _code_lines(pseudo)

    def source(pc):
        return ([_ref('cfg.json', f'/instructions/{instructions[pc][0]}')]
                if pc in instructions else [])

    def event(item):
        if item['block'] in blocks:
            events[item['block']].append(item)

    # A failed or omitted call-analysis stage must not make a call instruction
    # disappear from a branch's path. Keep the instruction as an unresolved stop.
    calls = list(calls)
    reported = {call.get('address') for _, call in calls}
    calls.extend((None, dict(address=pc, kind='call', status='unresolved', reason='call_record_unavailable'))
                 for pc, (_, ins) in instructions.items()
                 if pc in owner and pc not in reported and ins.get('control') == 'call')
    calls.sort(key=lambda pair: pair[1].get('address') or 0)
    for ordinal, (index, call) in enumerate(calls, 1):
        pc = call.get('address')
        item = dict(id=f'C{ordinal}', pc=pc, block=owner.get(pc),
                    name=(call.get('callee') or {}).get('name'),
                    group=_call_group(call, categories), status=call.get('status'),
                    kind=call.get('kind'),
                    target_kind=call.get('target_kind'), code=call_code.get(pc),
                    sources=([_ref('../../../analysis/calls.json', f'/records/{index}')]
                             if index is not None else []) + source(pc))
        result['calls'].append(item)
        if call.get('kind') in ('external_conditional_jump', 'external_jump', 'tail_call_candidate') and item['group'] != 'unresolved':
            external[pc, call.get('target')] = item
        if item['group'] != 'runtime_helper':
            event(item)
        if item['group'] == 'unresolved' or item['block'] is None:
            result['boundaries'].append(dict(pc=pc, reason=call.get('reason') or
                ('unresolved_call' if item['group'] == 'unresolved' else 'call_without_cfg_block'),
                sources=item['sources']))

    for i, edge in enumerate(edges):
        outgoing[edge.get('source_block')].append(i)
        if edge.get('status') == 'external_resolved' and (edge.get('instruction'), edge.get('target')) in external:
            continue
        if edge.get('status') != 'resolved' or edge.get('destination_block') not in blocks:
            result['boundaries'].append(dict(pc=edge.get('instruction'),
                reason=edge.get('reason') or 'missing_successor_block',
                sources=[_ref('cfg.json', f'/edges/{i}')]))
    for i, target in enumerate(cfg.get('unexplored_targets', [])):
        result['boundaries'].append(dict(pc=target.get('pc'),
            reason=target.get('reason') or 'unexplored_target',
            sources=[_ref('cfg.json', f'/unexplored_targets/{i}')]))

    for pc, (_, ins) in sorted(instructions.items()):
        if pc not in owner:
            continue
        control = ins.get('control')
        if control == 'return':
            item = dict(id=f'R{len(result["returns"]) + 1}', pc=pc, block=owner[pc], sources=source(pc))
            result['returns'].append(item)
            event(item)
        elif control == 'conditional':
            links = outgoing[owner[pc]]
            item = dict(id=f'B{len(result["branches"]) + 1}', pc=pc, block=owner[pc],
                code=conditions.get(('block', owner[pc])) or next(
                    (conditions['edge', i] for i in links if ('edge', i) in conditions), None),
                arms=[], sources=source(pc))
            result['branches'].append(item)
            event(item)
        elif control in ('trap', 'unsupported'):
            item = dict(id=f'X{pc:x}', pc=pc, block=owner[pc], sources=source(pc))
            event(item)
            result['boundaries'].append(dict(**item, reason=control))
    for items in events.values():
        # resolve_calls also reports conditional external transfers at the
        # branch PC. Reaching the branch is not yet taking its external arm.
        items.sort(key=lambda r: (r['pc'], not r['id'].startswith('B')))

    steps = 0

    def next_event(index):
        nonlocal steps
        witness, seen = [], set()
        while True:
            if steps >= max_steps:
                return dict(next=None, status='limited', path_edges=witness, reason='overview_step_limit')
            steps += 1
            edge = edges[index]
            witness.append(index)
            transfer = external.get((edge.get('instruction'), edge.get('target')))
            if edge.get('status') == 'external_resolved' and transfer:
                return dict(next=transfer['id'], status='linked_external', path_edges=witness, reason=None)
            dest = edge.get('destination_block')
            if edge.get('status') != 'resolved' or dest not in blocks:
                return dict(next=None, status='unresolved', path_edges=witness,
                            reason=edge.get('reason') or 'missing_successor_block')
            if events[dest]:
                return dict(next=events[dest][0]['id'], status='linked', path_edges=witness, reason=None)
            if dest in seen:
                return dict(next=None, status='cycle', path_edges=witness, reason='cycle_without_salient_event')
            seen.add(dest)
            if len(outgoing[dest]) != 1:
                return dict(next=None, status='unresolved', path_edges=witness, reason='no_unique_successor')
            index = outgoing[dest][0]

    for branch in result['branches']:
        links = outgoing[branch['block']]
        for i in links:
            edge = edges[i]
            branch['arms'].append(dict(kind=edge.get('kind'), target=edge.get('target'),
                source=_ref('cfg.json', f'/edges/{i}'), **next_event(i)))
        if {edges[i].get('kind') for i in links} != {'taken', 'fallthrough'}:
            result['boundaries'].append(dict(pc=branch['pc'], reason='incomplete_branch_edges',
                                             sources=branch['sources']))

    if not blocks:
        result['issues'].append('cfg_unavailable')
    else:
        if not cfg.get('processing_complete') or not cfg.get('cfg_closed') or cfg.get('issues'):
            result['issues'].append('cfg_incomplete')
        if any(arm['status'] in ('limited', 'unresolved') for b in result['branches'] for arm in b['arms']):
            result['issues'].append('branch_projection_partial')
        result['status'] = 'partial' if result['boundaries'] or result['issues'] else 'complete'
    result['steps'] = steps
    return result
