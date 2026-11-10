"""Join per-function outputs by module/index, never by name or entry PC."""
from .files import CATEGORIES, function_id, function_name, json_file, text_file
from .overview import OverviewIndex, overview_text
from presentation.go_pseudocode.annotations import annotated_text


def _indexed(rows, identity):
    result = {}
    for row in rows:
        key = tuple(identity(row))
        if key in result:
            raise ValueError('duplicate function identity in stage output')
        result[key] = row
    return result


def _complete(status):
    return (status.get('processing') is True and status.get('coverage') is True
            and status.get('convergence') is not False and not status.get('issues'))


def _has_body(text):
    return any(line.strip() and not line.lstrip().startswith('//') for line in (text or '').splitlines())


def _presentation(cfg, pseudo, machine):
    cfg, pseudo, machine = cfg or {}, pseudo or {}, machine or {}
    source_status = dict(pseudo.get('source_status') or {})
    if cfg:
        source_status.update(decode_complete=cfg.get('code_evidence', {}).get('decode_complete'),
            traversal=cfg.get('code_evidence', {}).get('traversal'),
            processing_complete=cfg.get('processing_complete'), cfg_closed=cfg.get('cfg_closed'),
            issues=cfg.get('issues', []), budget_events=cfg.get('budget_events', []),
            unexplored_instructions=cfg.get('unexplored_instructions', []),
            unexplored_targets=cfg.get('unexplored_targets', []))
    reason = ('cfg_budget_exceeded' if source_status.get('budget_events') else
              pseudo.get('fallback_reason') or 'go_pseudocode_unavailable')
    output = dict(format='unavailable', text=None, fallback_reason=reason,
                  line_map=[], source_map={}, source_status=source_status)
    if pseudo.get('mode') == 'go_like' and _has_body(pseudo.get('text')):
        output.update(format='go_like', text=pseudo['text'], fallback_reason=None,
                      line_map=pseudo.get('line_map', []), source_map=pseudo.get('source_map', {}))
    elif _has_body(machine.get('text')):
        use_go_map = _has_body(pseudo.get('text'))
        output.update(format='machine_fallback', text=pseudo['text'] if use_go_map else machine['text'],
                      line_map=pseudo.get('line_map', []) if use_go_map else [],
                      source_map=pseudo.get('source_map', {}) if use_go_map else {})
    elif cfg.get('instructions'):
        lines = ['// 의사코드 생성 불가: ' + reason, '// 복원한 어셈블리', '']
        mapping = []
        for i, instruction in enumerate(cfg['instructions']):
            lines.append(f'0x{instruction["address"]:x}: {instruction["mnemonic"]} {instruction.get("op_str", "")}'.rstrip())
            mapping.append(dict(line=len(lines), pcs=[instruction['address']],
                                instruction_ref=dict(file='cfg.json', pointer='/instructions/' + str(i))))
        output.update(format='assembly_fallback', text='\n'.join(lines), line_map=mapping,
            source_map=dict(basis='decoded_machine_instructions',
                            code_evidence_ref=dict(file='cfg.json', pointer='/code_evidence')))
    return output


def export_functions(root, snapshot):
    flow = snapshot.get('flow') or {}
    advanced = snapshot.get('advanced') or {}
    flows = _indexed(flow.get('functions', []), lambda r: (r['module_address'], r['function']['index']))
    go = _indexed((advanced.get('go_pseudocode') or {}).get('functions', []), lambda r: r['identity'])
    machine = _indexed((advanced.get('pseudocode') or {}).get('functions', []), lambda r: r['identity'])
    irs = _indexed(advanced.get('functions', []), lambda r: r['ir']['identity'])
    catalog = _indexed(snapshot.get('catalog', []), lambda r: r['identity'])
    by_category = {c: dict(discovered=0, processed=0, complete=0, partial=0, unprocessed=0) for c in CATEGORIES}
    for category in CATEGORIES:
        (root / 'functions' / category).mkdir(parents=True)
    rows = []
    code_counts = dict(decoded_complete=0, cfg_complete=0, cfg_closed=0, cfg_limited=0, cfg_not_built=0)
    pseudo_counts = dict(go_like=0, machine_fallback=0, assembly_fallback=0, unavailable=0)
    overviews = OverviewIndex(snapshot)
    artifact_links={}
    for i,link in enumerate(snapshot.get('relations',{}).get('artifact_contexts',())):
        ident=link.get('function_id')
        if ident:artifact_links.setdefault(ident,[]).append(dict(artifact_id=link['artifact_id'],category=link['category'],
            basis=link['basis'],confidence=link['confidence'],file='../../../relations.json',pointer='/artifact_contexts/'+str(i)))
    for key, entry in sorted(catalog.items()):
        identity = list(key)
        ident = function_id(identity)
        fn = entry['function']
        classification = entry.get('classification') or {}
        category = classification.get('category', 'unknown')
        if category not in CATEGORIES:
            category = 'unknown'
        directory = f'functions/{category}/{ident}__{function_name(fn.get("name"))}'
        folder = root / directory
        folder.mkdir()
        cfg = flows.get(key)
        pseudo = go.get(key)
        output = _presentation(cfg, pseudo, machine.get(key))
        code_status = ('unprocessed' if cfg is None else 'complete'
                       if cfg.get('processing_complete') and cfg.get('cfg_closed') and not cfg.get('issues') else 'partial')
        pseudo_status = ('unavailable' if output['format'] == 'unavailable' else 'complete'
                         if output['format'] == 'go_like' and _complete(pseudo.get('status', {})) else 'partial')
        status = 'unprocessed' if cfg is None else 'complete' if code_status == pseudo_status == 'complete' else 'partial'
        files = {'metadata': directory + '/metadata.json'}
        if cfg is not None:
            json_file(folder / 'cfg.json', dict(function_id=ident, **cfg))
            body = [fn.get('name') or '<unnamed>', '']
            body.extend(f'0x{i["address"]:x}: {i["mnemonic"]} {i.get("op_str", "")}'.rstrip() for i in cfg.get('instructions', []))
            gaps = cfg.get('code_evidence', {}).get('gaps', [])
            if gaps or code_status != 'complete':
                body.append('// partial code/CFG; see cfg.json for gaps, boundaries and issues')
            text_file(folder / 'assembly.txt', '\n'.join(body))
            files.update(cfg=directory + '/cfg.json', assembly=directory + '/assembly.txt')
        if key in machine and _has_body(machine[key].get('text')):
            text_file(folder / 'pseudocode.machine.txt', machine[key]['text'])
            files['machine_pseudocode'] = directory + '/pseudocode.machine.txt'
        if output['text'] is not None:
            style = 'go' if output['format'] == 'go_like' else 'fallback'
            text_file(folder / f'pseudocode.{style}.txt', output['text'])
            files['pseudocode'] = directory + f'/pseudocode.{style}.txt'
            if style == 'go':
                text_file(folder / 'pseudocode.annotated.txt',
                          annotated_text(pseudo.get('text', ''), pseudo.get('line_map', [])))
                files['annotated_pseudocode'] = directory + '/pseudocode.annotated.txt'
        if cfg is not None or pseudo is not None or key in machine:
            upstream = pseudo or {}
            json_file(folder / 'source_map.json', dict(function_id=ident,
                session_token=advanced.get('session_token'), revision=(advanced.get('go_pseudocode') or {}).get('revision'),
                mode=upstream.get('mode'), status=upstream.get('status'), fallback_reason=output['fallback_reason'],
                upstream_fallback_reason=upstream.get('fallback_reason'), output_format=output['format'],
                source_status=output['source_status'],
                paths_relative_to='function_directory',
                code_file=files.get('pseudocode', '').rsplit('/', 1)[-1] or None,
                annotated_code_file='pseudocode.annotated.txt' if output['format'] == 'go_like' else None,
                line_map=output['line_map'], source_map=output['source_map'],
                evidence_file='../../../evidence.json', analysis_file='analysis.json' if key in irs else None))
            files['source_map'] = directory + '/source_map.json'
        if key in irs:
            json_file(folder / 'analysis.json', irs[key])
            files['analysis'] = directory + '/analysis.json'
        omitted = [r for r in flow.get('unprocessed_functions', []) if tuple(r.get('identity', ())) == key]
        record = dict(id=ident, identity=identity, name=fn.get('name'), category=category,
                      entry_pc=fn.get('entry_pc'), directory=directory, status=status,
                      code_status=code_status, pseudocode_status=pseudo_status, files=files,
                      pseudocode_format=output['format'], fallback_reason=output['fallback_reason'],
                      unprocessed=omitted)
        overview = overviews.for_function(ident, pseudo, cfg=cfg, category=category)
        files['overview'] = directory + '/overview.txt'
        text_file(folder / 'overview.txt', overview_text(record, entry, pseudo, overview))
        json_file(folder / 'metadata.json', dict(**record, function=fn, classification=classification,
                  source_paths=entry.get('source_paths', []), entry_source=entry.get('entry_source', {}),
                  artifact_contexts=artifact_links.get(ident,[]), overview=overview))
        rows.append(record)
        counts = by_category[category]
        counts['discovered'] += 1
        counts[status] += 1
        if cfg is not None:
            counts['processed'] += 1
        code_counts['decoded_complete'] += (cfg or {}).get('code_evidence', {}).get('decode_complete') is True
        code_counts['cfg_complete'] += (cfg or {}).get('processing_complete') is True
        code_counts['cfg_closed'] += (cfg or {}).get('cfg_closed') is True
        code_counts['cfg_limited'] += bool((cfg or {}).get('budget_events'))
        code_counts['cfg_not_built'] += not bool((cfg or {}).get('blocks'))
        pseudo_counts[output['format']] += 1
    json_file(root / 'functions/index.json', dict(schema_version=1, functions=rows,
              categories=by_category, identity_basis='module_address_and_function_index'))
    total = {name: sum(row[name] for row in by_category.values()) for name in next(iter(by_category.values()))}
    return dict(**total, categories=by_category, code=code_counts, pseudocode=pseudo_counts,
                processed_meaning='CFG stage returned a record; not proof of CFG or pseudocode completion',
                code_counts_overlap=True)
