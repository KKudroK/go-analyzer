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
        code_status = ('unprocessed' if cfg is None else 'complete'
                       if cfg.get('processing_complete') and cfg.get('cfg_closed') and not cfg.get('issues') else 'partial')
        pseudo_status = ('unavailable' if pseudo is None else 'complete'
                         if pseudo.get('mode') == 'go_like' and _complete(pseudo.get('status', {})) else 'partial')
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
        if key in machine and machine[key].get('text'):
            text_file(folder / 'pseudocode.machine.txt', machine[key]['text'])
            files['machine_pseudocode'] = directory + '/pseudocode.machine.txt'
        if pseudo is not None:
            style = 'go' if pseudo.get('mode') == 'go_like' else 'fallback'
            text_file(folder / f'pseudocode.{style}.txt', pseudo.get('text', ''))
            files['pseudocode'] = directory + f'/pseudocode.{style}.txt'
            if style == 'go':
                text_file(folder / 'pseudocode.annotated.txt',
                          annotated_text(pseudo.get('text', ''), pseudo.get('line_map', [])))
                files['annotated_pseudocode'] = directory + '/pseudocode.annotated.txt'
            json_file(folder / 'source_map.json', dict(function_id=ident,
                session_token=advanced.get('session_token'), revision=(advanced.get('go_pseudocode') or {}).get('revision'),
                mode=pseudo.get('mode'), status=pseudo.get('status'), fallback_reason=pseudo.get('fallback_reason'),
                paths_relative_to='function_directory',
                code_file=f'pseudocode.{style}.txt',
                annotated_code_file='pseudocode.annotated.txt' if style == 'go' else None,
                line_map=pseudo.get('line_map', []), source_map=pseudo.get('source_map', {}),
                evidence_file='../../../evidence.json', analysis_file='analysis.json' if key in irs else None))
            files['source_map'] = directory + '/source_map.json'
        if key in irs:
            json_file(folder / 'analysis.json', irs[key])
            files['analysis'] = directory + '/analysis.json'
        omitted = [r for r in flow.get('unprocessed_functions', []) if tuple(r.get('identity', ())) == key]
        record = dict(id=ident, identity=identity, name=fn.get('name'), category=category,
                      entry_pc=fn.get('entry_pc'), directory=directory, status=status,
                      code_status=code_status, pseudocode_status=pseudo_status, files=files,
                      unprocessed=omitted)
        overview = overviews.for_function(ident, pseudo)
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
    json_file(root / 'functions/index.json', dict(schema_version=1, functions=rows,
              categories=by_category, identity_basis='module_address_and_function_index'))
    total = {name: sum(row[name] for row in by_category.values()) for name in next(iter(by_category.values()))}
    return dict(**total, categories=by_category)
