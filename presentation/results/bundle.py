"""Publish one self-contained result run; never mix or overwrite runs."""
from datetime import datetime, timezone
from pathlib import Path
import shutil
from uuid import uuid4
from .files import json_file, text_file, safe_component
from .functions import export_functions
from .validation import validate_snapshot


def write_bundle(snapshot, output_root='result', *, run_id=None):
    if snapshot.get('schema_version') != 1:
        raise ValueError('unsupported result snapshot schema')
    validate_snapshot(snapshot)
    advanced = snapshot.get('advanced') or {}
    token = snapshot.get('analysis', {}).get('session_token')
    if advanced and advanced.get('session_token') != token:
        raise ValueError('mixed result sessions')
    artifacts = snapshot.get('artifacts', {})
    for category in artifacts:
        safe_component(category)
    if run_id is None:
        run_id = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '_' + uuid4().hex[:12]
    safe_component(run_id)
    root = Path(output_root)
    root.mkdir(parents=True, exist_ok=True)
    target = root / run_id
    # Reserve exclusively. A failed export may remove only the directory it created.
    target.mkdir(exist_ok=False)
    try:
        (target / '.incomplete').write_text('writing\n', encoding='utf-8')
        json_file(target / 'analysis.json', dict(snapshot.get('analysis', {}), schema_version=1, run_id=run_id,
                  address_encoding='integer; use arbitrary-precision JSON parsing for 64-bit values',
                  paths_relative_to='run_directory'))
        counts = export_functions(target, snapshot)
        for category, stage in artifacts.items():
            if not isinstance(stage, dict) or 'status' not in stage:
                raise ValueError('artifact requires explicit stage status')
            if category == 'network':
                from .network import normalize_network, network_text
                stage = normalize_network(snapshot)
                json_file(target / 'artifacts' / 'network.json', stage)
                text_file(target / 'artifacts' / 'network.txt', network_text(stage))
            else:
                json_file(target / 'artifacts' / (category + '.json'), stage)
        json_file(target / 'relations.json', snapshot.get('relations', {}))
        json_file(target / 'evidence.json', snapshot.get('evidence', {}))
        flow = snapshot.get('flow') or {}
        json_file(target / 'analysis/calls.json', dict(status='complete' if flow.get('completion', {}).get('call_targets') is True else 'partial' if flow else 'unavailable',
                  records=flow.get('calls', [])))
        for name, key in [('interprocedural', 'interprocedural'), ('taint', 'taint')]:
            value = advanced.get(key)
            if value is None:
                stages = snapshot.get('summary', {}).get('stages', {})
                attempted = stages.get('calls', stages.get('reconstruction')) if name == 'interprocedural' else stages.get('taint')
                value = dict(status='unavailable' if attempted is not None else 'not_requested',
                             issues=[] if attempted is None else attempted.get('issues', []), records=[])
            json_file(target / 'analysis' / (name + '.json'), value)
        json_file(target / 'summary.json', dict(snapshot.get('summary', {}), schema_version=1, run_id=run_id,
                  export_complete=True, functions=counts))
        (target / '.incomplete').unlink()
    except BaseException:
        shutil.rmtree(target)
        raise
    return target
