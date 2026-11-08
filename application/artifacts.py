"""Serialize observed process artifacts and preserve their exact read provenance."""
from dataclasses import asdict
import hashlib
import json


def envelope(report):
    raw = report.to_dict()
    return dict(status='complete' if report.complete else 'partial', issues=list(raw.get('issues', [])), records=raw)


def mappings(memory):
    return dict(status='complete', issues=[], records=dict(
        mappings=[asdict(x) for x in memory.mappings],
        captured_ranges=[asdict(x) for x in memory.captured_ranges],
        file_mappings=[dict(start=x.start,end=x.end,file_offset=x.file_offset,path=x.path,path_bytes_hex=x.path_bytes.hex()) for x in memory.file_mappings],
        capture_complete=memory.capture_complete, warnings=list(memory.warnings)))


def thread_registers(memory):
    return dict(status='complete', issues=[], records=[dict(tid=t.tid, registers=dict(t.registers),
        fp_registers_hex=t.fp_registers.hex() if t.fp_registers is not None else None,
        xstate_hex=t.xstate.hex() if t.xstate is not None else None,
        evidence_kind='memory_observed', source='ELF_PT_NOTE') for t in memory.threads])


def typed_strings(objects):
    rows=[]
    for value in objects.get('records', {}).get('views', []):
        if value.get('kind')=='string':
            rows.append(dict(id='string:'+value['id'], object_id=value['id'],
                virtual_address=value['view']['address'], value=value.get('value'),
                type_basis=value['view'].get('type_basis'), status=value['status'],
                evidence_kind='memory_observed', evidence=value.get('evidence', []), issues=value.get('issues', [])))
    return dict(status=objects['status'], issues=list(objects.get('issues', [])),
                scope='decoded_typed_object_strings; not_whole_memory_string_scan', records=rows)


def collect_read_evidence(artifacts, evidence, session_token):
    """Content-address each actual read; keep fragment lists and holes, never pad.

    JSON pointers identify the read in the corresponding category document. The
    original read structure remains unchanged so parser-specific field evidence
    can still be audited.
    """
    for category, stage in artifacts.items():
        references=[]
        stack=[(stage.get('records'), '/records')]
        while stack:
            node, path=stack.pop()
            if isinstance(node, dict):
                if all(k in node for k in ('address','size','fragments','gaps')):
                    row=dict(kind='memory_read',session_token=session_token,virtual_address=node['address'],size=node['size'],
                             status=node.get('status'),fragments=[dict(virtual_address=f['address'],core_file_offset=f['file_offset'],
                                size=f['size'],bytes_hex=f.get('hex',f.get('bytes_hex'))) for f in node['fragments']],
                             gaps=node['gaps'])
                    key='read_'+hashlib.sha256(json.dumps(row,sort_keys=True,separators=(',',':')).encode()).hexdigest()[:32]
                    evidence.setdefault(key,row);references.append(dict(json_pointer=path,evidence_id=key))
                    continue
                for key,value in node.items():
                    escaped=str(key).replace('~','~0').replace('/','~1')
                    stack.append((value,path+'/'+escaped))
            elif isinstance(node,(list,tuple)):
                stack.extend((value,path+'/'+str(i)) for i,value in enumerate(node))
        if references:stage['evidence_refs']=references
