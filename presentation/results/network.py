"""Request-oriented views of typed user-memory evidence, without memory reads.

The original records remain at their existing JSON pointers. Display aliases
are generated object references, never recovered source variable names.
"""
from collections import defaultdict
from ipaddress import ip_address
import re
from urllib.parse import quote, unquote_to_bytes, urlsplit

from .files import function_id
from .overview import _display


def _ref(file, pointer):
    return dict(file=file, pointer=pointer)


def _key(value):
    return str(value).replace('~', '~0').replace('/', '~1')


def _url(components):
    result = dict(value=None, status='unavailable', basis='recovered_URL_components',
                  original_serialization=False, components=components, issues=[],
                  unmodeled_components=['User', 'ForceQuery', 'OmitHost', 'RawFragment'])
    def value(name):
        row = components.get(name, {})
        return row.get('value') if row.get('status') in ('valid', 'partial') and isinstance(row.get('value'), str) else None
    required = ('Scheme', 'Host', 'Path', 'RawQuery')
    missing = [k for k in required if value(k) is None]
    if missing:
        result['issues'] = ['missing_URL_component:' + k for k in missing]
        return result
    optional = ('RawPath', 'Fragment', 'Opaque')
    result['issues'].extend('missing_URL_component:' + k for k in optional if value(k) is None)
    scheme, host, path, query = (value(k) for k in required)
    opaque, fragment = value('Opaque'), value('Fragment')
    if (scheme and not re.fullmatch(r'[A-Za-z][A-Za-z0-9+.-]*', scheme)) or re.search(r'[\x00-\x20\x7f/#?@\\]', host):
        result.update(status='invalid', issues=['invalid_URL_scheme_or_host'])
        return result
    try:
        authority = urlsplit('//' + host)
        port = authority.port
    except ValueError:
        result.update(status='invalid', issues=['invalid_URL_authority'])
        return result
    hostname = authority.hostname
    host_kind = None
    if hostname:
        try:
            ip_address(hostname); host_kind = 'ip'
        except ValueError:
            host_kind = 'hostname'
    escaped = quote(path, safe="/:@-._~!$&'()*+,;=")
    raw_path = value('RawPath')
    if raw_path:
        if (not re.search(r"[^A-Za-z0-9/:@\-._~!$&'()*+,;=%]|%(?![0-9A-Fa-f]{2})", raw_path)
                and unquote_to_bytes(raw_path) == path.encode('utf-8')):
            escaped = raw_path
        else:
            result['issues'].append('invalid_RawPath_ignored')
    if opaque:
        text = (scheme + ':' if scheme else '') + opaque
    else:
        if host and escaped and not escaped.startswith('/'):
            escaped = '/' + escaped
        # A leading // or a colon in a relative first segment has URI meaning.
        if not scheme and not host and (escaped.startswith('//') or ':' in escaped.split('/')[0]):
            escaped = './' + escaped
        text = (scheme + ':' if scheme else '') + ('//' + host if host else '') + escaped
    if query:
        text += '?' + query
    if fragment:
        text += '#' + quote(fragment, safe="/:?@-._~!$&'()*+,;=")
    result.update(value=text, host=hostname, host_kind=host_kind, port=port,
                  status='partial' if result['issues'] or any(components[k]['status'] != 'valid' for k in required + optional) else 'reconstructed')
    return result


def normalize_network(snapshot):
    artifacts = snapshot.get('artifacts', {})
    report = artifacts['network']
    records = report.get('records', [])
    views = {}
    for i, view in enumerate(artifacts.get('objects', {}).get('records', {}).get('views', [])):
        ident = view['id']
        views[ident] = None if ident in views else (i, view)
    names = {function_id(row['identity']): row['function'].get('name') for row in snapshot.get('catalog', [])}
    links = defaultdict(list)
    for kind in ('artifact_contexts', 'resource_contexts'):
        for i, link in enumerate(snapshot.get('relations', {}).get(kind, [])):
            if link.get('category') in ('network', 'sockets'):
                links[link['category'], link.get('artifact_id', link.get('resource_id'))].append((kind, i, link))

    def field(category, ordinal, name, raw):
        source = _ref(category + '.json', '/records/' + str(ordinal) + '/fields/' + _key(name))
        out = {k: raw[k] for k in ('value', 'status', 'reason', 'field_path', 'evidence_refs') if k in raw}
        out.update(source=source, memory_reads=[])
        found = views.get(raw.get('view_id'))
        if found:
            i, view = found
            for j, evidence in enumerate(view.get('evidence', [])):
                out['memory_reads'].append(dict(
                    virtual_address=evidence['address'], size=evidence['size'], status=evidence['status'],
                    fragments=[dict(virtual_address=f['address'], size=f['size'], core_file_offset=f['file_offset'])
                               for f in evidence.get('fragments', [])], gaps=evidence.get('gaps', []),
                    source=_ref('objects.json', f'/records/views/{i}/evidence/{j}')))
        return out

    def contexts(category, ident):
        groups = {}
        for kind, i, link in links[category, ident]:
            context = link.get('context')
            if not context:
                continue
            owner = link.get('function_id') or (link.get('function') or {}).get('function_id')
            key = (context.get('goid'), context.get('frame_index'), owner,
                   link.get('status'), link.get('confidence'), link.get('basis'), context.get('basis'))
            if key not in groups:
                groups[key] = dict(goid=key[0], frame_index=key[1], function_id=owner, function=names.get(owner),
                                   status=key[3], confidence=key[4], basis=key[5], root_basis=key[6], sources=[])
            groups[key]['sources'].append(_ref('../relations.json', '/' + kind + '/' + str(i)))
        return list(groups.values())

    normalized = dict(schema_version=1, paths_relative_to='artifact_directory',
                      alias_kind='generated_object_reference', requests=[], responses=[], urls=[],
                      connections=[], string_candidates=[], other_records=[],
                      coverage={k: artifacts.get(k, {}).get('status', 'unavailable')
                                for k in ('network', 'sockets', 'objects', 'artifact_contexts', 'resource_contexts')})
    url_views = defaultdict(list)
    for i, record in enumerate(records):
        if record.get('kind') == 'url_object':
            for view_id in record.get('source_views', []):
                url_views[view_id].append((i, record))
    aliases = defaultdict(int)
    for category, rows in [('network', records), ('sockets', artifacts.get('sockets', {}).get('records', []))]:
        for i, record in enumerate(rows):
            kind = record['kind']
            source = _ref(category + '.json', '/records/' + str(i))
            if kind.endswith('_candidate'):
                normalized['string_candidates'].append(dict(
                    kind=kind, value=record.get('value'), confidence=record.get('confidence'),
                    classification_basis=record.get('classification_basis'), source=source))
                continue
            group, prefix = {'http_request': ('requests', 'request'), 'http_response': ('responses', 'response'),
                             'url_object': ('urls', 'url'), 'socket': ('connections', 'socket'),
                             'socket_host': ('connections', 'host')}.get(kind, ('other_records', 'object'))
            item = dict(alias=prefix + str(aliases[prefix]), record_id=record['id'], kind=kind,
                        type_name=record.get('type_name'), object_address=record.get('virtual_address'),
                        status=record.get('status'), issues=record.get('issues', []), source=source,
                        contexts=contexts(category, record['id']))
            aliases[prefix] += 1
            item['reference_type'] = '*' + item['type_name'] if item['type_name'] and type(item['object_address']) is int else item['type_name']
            fields = {name: field(category, i, name, raw) for name, raw in record.get('fields', {}).items()}
            item['fields'] = fields
            if kind == 'http_request':
                item.update(method=fields.get('Method'), host=fields.get('Host'), request_uri=fields.get('RequestURI'))
                components = {k.removeprefix('URL.'): v for k, v in fields.items() if k.startswith('URL.')}
                # Only an explicitly traversed URL object can supply optional fields.
                # Equal strings/hosts in another object are never a join key.
                trail = {v for name, raw in record['fields'].items() if name.startswith('URL.')
                         for v in raw.get('source_views', [])}
                related = {n: row for view_id in trail for n, row in url_views.get(view_id, [])}
                if len(related) == 1:
                    ordinal, url_record = next(iter(related.items()))
                    for name in ('RawPath', 'Fragment', 'Opaque'):
                        if name in url_record['fields']:
                            components[name] = field('network', ordinal, name, url_record['fields'][name])
                item['url'] = _url(components)
            elif kind == 'url_object':
                item['url'] = _url(fields)
            normalized[group].append(item)
    return dict(status=report.get('status'), normalized=normalized,
                **{k: v for k, v in report.items() if k != 'status'})


def _text(value):
    if value is None:
        return '미복원'
    text = _display(value)
    return text[1:-1] if isinstance(value, str) and text.startswith('"') and text.endswith('"') else text


def _address(value):
    return hex(value) if type(value) is int else '미복원'


def network_text(report):
    normalized = report['normalized']
    lines = ['User Memory 네트워크 정보',
             'request0 등은 표시용 객체 이름이며 *T는 발견된 T 객체에 대한 참조 표기입니다.',
             'URL은 복원한 구성 필드로 조합한 표시값입니다. 통신 실행 여부를 확정하지 않습니다.',
             '복원 범위: ' + ', '.join(k + '=' + v for k, v in normalized['coverage'].items()), '']
    for group in ('requests', 'responses', 'urls', 'connections', 'other_records'):
        for item in normalized[group]:
            lines += [item['alias'], '  타입:       ' + _text(item['reference_type'])]
            if group == 'requests':
                lines.append('  Method:     ' + _text((item.get('method') or {}).get('value')))
            if 'url' in item:
                lines.append('  URL:        ' + _text(item['url']['value']))
                if item['url']['status'] in ('partial', 'unavailable', 'invalid'):
                    lines.append('  URL 상태:   ' + item['url']['status'] + ' / ' + _text(item['url']['issues']))
            if group in ('connections', 'responses', 'other_records'):
                for name, field in item['fields'].items():
                    lines.append('  ' + name + ': ' + _text(field.get('value')) + ' [' + str(field.get('status')) + ']')
            lines += ['  객체 위치:  ' + _address(item['object_address']),
                      '  복원 상태:  ' + str(item['status'])]
            if item['contexts']:
                for context in item['contexts']:
                    lines.append('  실행 문맥:  Goroutine ' + str(context['goid']) + ', 프레임 ' +
                                 str(context['frame_index']) + ', ' + _text(context['function']) +
                                 ' [연결 ' + str(context['confidence']) + ', ' + str(context['status']) + ']')
                    lines.append('              근거 ' + _text(context['root_basis'] or context['basis']) +
                                 ', 참조 경로 ' + str(len(context['sources'])) + '개')
            else:
                lines.append('  실행 문맥:  복원된 연결 없음')
            source = item['source']
            lines += ['  증거:       ' + source['file'] + '#' + source['pointer']]
            proof_fields = dict(item['fields'])
            if 'url' in item:
                proof_fields.update({'URL.' + k: v for k, v in item['url']['components'].items()})
            seen = set()
            for name, field in proof_fields.items():
                for read in field.get('memory_reads', []):
                    ref = read['source']; key = (ref['file'], ref['pointer'])
                    if key in seen:
                        continue
                    seen.add(key)
                    for fragment in read['fragments']:
                        lines.append('    ' + name + ': VA ' + _address(fragment['virtual_address']) +
                                     ', core+' + _address(fragment['core_file_offset']) + ', ' +
                                     str(fragment['size']) + ' bytes [' + read['status'] + ']')
                    if read['gaps']:
                        lines.append('    ' + name + ': 미수집 구간 ' + _text(read['gaps']))
            lines.append('')
    if normalized['string_candidates']:
        lines += ['문자열 형식 후보', '  아래 값은 객체의 네트워크 용도가 확인된 정보와 별도로 보존합니다.']
        for candidate in normalized['string_candidates']:
            lines.append('  ' + candidate['kind'] + ': ' + _text(candidate['value']) +
                         ' [' + str(candidate['confidence']) + ']')
    lines += ['', '원본 필드와 바이트는 network.json의 records, sockets.json, objects.json에 보존됩니다.',
              '정규화된 항목과 실행 문맥의 원본 참조는 network.json의 normalized에서 확인할 수 있습니다.']
    return '\n'.join(lines)
