"""Readable projections of existing facts, with explicit links to raw reports.

Never infer resource ownership from names or values, or substitute observed
snapshot values into static code. All references are relative to the function
directory; incomplete upstream results remain incomplete.
"""
from collections import defaultdict
import json

from .files import function_id
from .code_overview import summarize_code


def _identity(value):
    if isinstance(value, (list, tuple)) and len(value) == 2 and all(type(x) is int for x in value):
        return function_id(value)
    return None


def _ref(file, pointer):
    return dict(file='../../../' + file, pointer=pointer)


def _pointer(value):
    return str(value).replace('~', '~0').replace('/', '~1')


class OverviewIndex:
    def __init__(self, snapshot):
        self.artifacts = snapshot.get('artifacts', {})
        self.categories = {tuple(r['identity']): (r.get('classification') or {}).get('category')
                           for r in snapshot.get('catalog', [])}
        self.frames = defaultdict(list)
        self.values = defaultdict(list)
        self.links = defaultdict(list)
        self.calls = defaultdict(list)
        relations = snapshot.get('relations', {})
        for i, row in enumerate(relations.get('frame_functions', [])):
            self.frames[row.get('function_id')].append(dict(
                **row, source=_ref('relations.json', '/frame_functions/' + str(i))))
        for i, row in enumerate(self.artifacts.get('frame_values', {}).get('records', {}).get('frames', [])):
            ident = _identity(row.get('identity'))
            if ident:
                self.values[ident].append((i, row))
        for kind in ('resource_contexts', 'artifact_contexts'):
            for i, row in enumerate(relations.get(kind, [])):
                ident = row.get('function_id') or (row.get('function') or {}).get('function_id')
                ident = ident or _identity(row.get('function_identity'))
                if ident:
                    self.links[ident].append((kind, i, row))
        for i, row in enumerate((snapshot.get('flow') or {}).get('calls', [])):
            ident = _identity(row.get('caller'))
            if ident:
                self.calls[ident].append((i, row))
        self.records = {}
        for category, report in self.artifacts.items():
            rows = report.get('records', []) if isinstance(report, dict) else []
            if not isinstance(rows, list):
                continue
            for i, row in enumerate(rows):
                if not isinstance(row, dict) or 'id' not in row:
                    continue
                key = category, row['id']
                self.records[key] = None if key in self.records else (i, row)

    def for_function(self, ident, pseudo, *, cfg=None, category=None):
        result = dict(scope='static_code_and_separate_snapshot_observations',
                      frames=self.frames[ident], frame_values=[], resources=[], calls=[], issues=[])
        result['coverage'] = {name: dict(status=self.artifacts.get(name, {}).get('status', 'unreported'),
                                         issues=self.artifacts.get(name, {}).get('issues', []))
                              for name in ('frame_values', 'resource_contexts', 'artifact_contexts')}
        for i, frame in self.values[ident]:
            base = '/records/frames/' + str(i)
            summary = {k: frame.get(k) for k in ('id', 'goid', 'frame_index', 'raw_pc', 'status', 'issues')}
            summary['source'] = _ref('artifacts/frame_values.json', base)
            for group in ('values', 'local_candidates', 'machine_values'):
                summary[group] = []
                for j, value in enumerate(frame.get(group, [])):
                    item = {k: value[k] for k in (
                        'id', 'role', 'variable_role', 'index', 'argument_index', 'component_index',
                        'component', 'type', 'storage', 'size', 'value', 'status', 'basis',
                        'liveness', 'pointer_evidence') if k in value}
                    obj = value.get('object') or {}
                    item['object'] = {k: obj[k] for k in ('address', 'status', 'pointer_proven') if k in obj}
                    item['source'] = _ref('artifacts/frame_values.json', base + '/' + group + '/' + str(j))
                    summary[group].append(item)
            result['frame_values'].append(summary)
        resources = {}
        for kind, i, link in self.links[ident]:
            resource_category = link.get('category')
            key = resource_category, link.get('resource_id', link.get('artifact_id'))
            found = self.records.get(key)
            if found is None:
                if 'unresolved_resource_reference' not in result['issues']:
                    result['issues'].append('unresolved_resource_reference')
                continue
            ordinal, record = found
            if key not in resources:
                base = '/records/' + str(ordinal)
                item = {k: record[k] for k in (
                    'id', 'kind', 'status', 'value', 'components', 'virtual_address', 'type_name',
                    'confidence', 'classification_basis', 'fd_state', 'host_basis', 'issues',
                    'name', 'interpretation', 'execution_proven') if k in record}
                item.update(category=resource_category, source=_ref('artifacts/' + resource_category + '.json', base),
                            fields={}, links=[])
                for name, field in record.get('fields', {}).items():
                    item['fields'][name] = {k: field[k] for k in ('value', 'status', 'reason', 'field_path') if k in field}
                    item['fields'][name]['source'] = _ref('artifacts/' + resource_category + '.json',
                                                         base + '/fields/' + _pointer(name))
                resources[key] = item
            relation = {k: link[k] for k in ('status', 'confidence', 'basis', 'context', 'pc', 'execution_proven') if k in link}
            relation['source'] = _ref('relations.json', '/' + kind + '/' + str(i))
            resources[key]['links'].append(relation)
        result['resources'] = list(resources.values())
        line_pcs = defaultdict(list)
        for line in (pseudo or {}).get('line_map', []):
            for pc in line.get('pcs', []):
                line_pcs[pc].append(line['line'])
        for i, call in self.calls[ident]:
            callee = call.get('callee') or {}
            result['calls'].append(dict(
                pc=call.get('address'), name=callee.get('name'),
                status=call.get('status'), target_kind=call.get('target_kind'),
                lines=line_pcs[call.get('address')],
                source=_ref('analysis/calls.json', '/records/' + str(i))))
        if category == 'application':
            result['code'] = summarize_code(cfg, pseudo, self.calls[ident], self.categories)
        return result


def _display(value):
    text = json.dumps(value, ensure_ascii=False)
    # Memory-controlled text stays on one line, including Unicode separators.
    text = text.translate({0x85: r'\u0085', 0x2028: r'\u2028', 0x2029: r'\u2029'})
    return text if len(text) <= 240 else text[:240] + '... [미리보기, 전체 값은 원본 참조]'


def _address(value):
    return hex(value) if type(value) is int else '미확인'


def _source(reference):
    return reference['file'] + '#' + reference['pointer']


def _code_overview_text(summary):
    transfers = {'external_conditional_jump': '조건부 외부 전이',
                 'external_jump': '외부 전이', 'tail_call_candidate': '꼬리 호출 후보'}
    lines = ['', '애플리케이션 코드 요약 [' + summary['status'] + ']',
             '  정적 CFG에서 확인한 가능 경로입니다. 실제 실행 순서나 호출 성공을 뜻하지 않습니다.',
             '  C는 호출, B는 분기, R은 반환 지점입니다. 번호는 실행 순서가 아닙니다.',
             '', '주요 호출']
    primary = [r for r in summary['calls'] if r['group'] in ('primary', 'unresolved')]
    for call in primary:
        name = _display(call['name']) if call['name'] is not None else '대상 미확인'
        line = '  ' + call['id'] + ' ' + name + '  PC ' + _address(call['pc'])
        if call.get('kind') in transfers:
            line += ' [' + transfers[call['kind']] + ']'
        code = call['code']
        if code and not any(word in code['text'] for word in ('callUnknownABI', 'machineState', 'unknownRegister')):
            line += ' / ' + _display(code['text']) + ' (코드 행 ' + str(code['line']) + ')'
        else:
            line += ' / 인자 표현 미복원'
        if call['group'] == 'unresolved':
            line += ' [호출 대상 미해결]'
        lines.append(line)
    if not primary:
        lines.append('  복원된 주요 호출 없음. 호출이 없었다는 의미는 아닙니다.')
    lines += ['', '분기와 다음 동작',
              '  각 경로에서 다음 호출, 분기 또는 반환까지만 연결합니다. 조건의 참과 거짓은 단정하지 않습니다.']
    events = {r['id']: r for kind in ('calls', 'branches', 'returns') for r in summary[kind]}
    events.update((r['id'], r) for r in summary['boundaries'] if 'id' in r)
    for branch in summary['branches']:
        code = branch['code']
        label = (_display(code['text']) + ' (코드 행 ' + str(code['line']) + ')'
                 if code else '조건식 미복원')
        lines.append('  ' + branch['id'] + ' PC ' + _address(branch['pc']) + ' / 관련 코드: ' + label)
        arms = branch['arms']
        same_next = (len(arms) == 2 and {a['kind'] for a in arms} == {'taken', 'fallthrough'}
                     and all(a['status'] == 'linked' for a in arms) and arms[0]['next'] == arms[1]['next'])
        for arm in arms[:1] if same_next else arms:
            route = ('양쪽 경로의 다음 동작' if same_next else
                     {'taken': '분기 목적지', 'fallthrough': '다음 경로'}.get(arm['kind'], arm['kind']))
            target = events.get(arm['next'])
            if target:
                if 'name' in target:
                    meaning = _display(target['name']) if target['name'] is not None else '대상 미확인'
                    if target.get('kind') in transfers:
                        meaning += ' [' + transfers[target['kind']] + ']'
                elif 'reason' in target:
                    meaning = {'trap': '중단 명령', 'unsupported': '해석 미지원 명령'}.get(target['reason'], target['reason'])
                else:
                    meaning = '반환' if target['id'].startswith('R') else '분기'
                end = target['id'] + ' ' + meaning
            else:
                end = ('순환 경로' if arm['status'] == 'cycle' else '미해결') + ' / ' + _display(arm['reason'])
            lines.append('    ' + str(route) + ' → ' + end)
        if not branch['arms']:
            lines.append('    미해결: 분기 경로 정보 없음')
    if not summary['branches']:
        lines.append('  복원된 조건 분기 없음')
    lines += ['', '반환과 오류 경로']
    for ret in summary['returns']:
        lines.append('  ' + ret['id'] + ' PC ' + _address(ret['pc']) + ' / 반환값 의미는 원본 코드 참조')
    for call in summary['calls']:
        if call['group'] == 'panic':
            lines.append('  ' + call['id'] + ' ' + _display(call['name']) + '  PC ' + _address(call['pc']) + ' / panic 호출 경로')
    lines.append('  오류 반환 여부는 타입과 조건이 확인된 경우에만 원본 코드에서 판단할 수 있습니다.')
    lines += ['', '미해결 경계']
    for boundary in summary['boundaries']:
        lines.append('  PC ' + _address(boundary['pc']) + ' / ' + _display(boundary['reason']))
    for issue in summary['issues']:
        lines.append('  ' + _display(issue))
    if not summary['boundaries'] and not summary['issues']:
        lines.append('  CFG 연결에서 발견된 미해결 경계 없음. 인자와 조건의 전체 복원을 뜻하지 않습니다.')
    helpers = defaultdict(list)
    for call in summary['calls']:
        if call['group'] == 'runtime_helper':
            helpers[call['name']].append(call['id'])
    lines += ['', '런타임 보조 호출', '  런타임 소속과 호출 대상 이름이 확인된 호출을 표시상 묶었습니다.']
    for name, ids in helpers.items():
        lines.append('  ' + _display(name) + ' ' + str(len(ids)) + '회 / ' + ', '.join(ids))
    if not helpers:
        lines.append('  묶은 호출 없음')
    lines += ['  전체 호출과 PC: metadata.json#/overview/code/calls',
              '  분기별 원본 CFG 경로: metadata.json#/overview/code/branches',
              '  조건과 호출 표현의 코드 행: pseudocode.go.txt 및 source_map.json']
    return lines


def overview_text(record, entry, pseudo, overview):
    fn = entry['function']
    source = entry.get('entry_source') or {}
    lines = [
        '함수: ' + _display(fn.get('name')),
        '분류: ' + record['category'],
        '소스: ' + _display(source.get('value') or entry.get('source_paths', [])),
        '진입 PC: ' + _address(fn.get('entry_pc')),
        '코드 범위: ' + _display(fn.get('code_ranges', [])),
        '코드 복원: ' + record['code_status'] + ' / Go 표현: ' + record['pseudocode_status'],
        '출력 형식: ' + record.get('pseudocode_format', 'unavailable'),
        '서명 근거: ' + str((pseudo or {}).get('signature', {}).get('status', 'unavailable')),
        '변수명은 생성된 이름입니다. 관측값은 코드의 상수로 대입하지 않습니다.',
    ]
    if 'code' in overview:
        lines += _code_overview_text(overview['code'])
    else:
        lines += ['', '코드에 나타난 호출']
        if not overview['calls']:
            lines.append('  복원된 호출 정보 없음. 호출이 없었다는 의미는 아닙니다.')
        for call in overview['calls']:
            lines.append('  ' + _address(call['pc']) + '  ' + _display(call['name']) +
                         ' [' + str(call['status']) + ']  코드 행 ' + str(call['lines']))
            lines.append('    근거: ' + _source(call['source']))
    lines += ['', '수집 시점의 실행 문맥']
    if not overview['frames']:
        lines.append('  연결된 프레임 없음. 실행되지 않았다는 의미는 아닙니다.')
    for frame in overview['frames']:
        lines.append('  Goroutine ' + str(frame.get('goid')) + ' / 프레임 ' + str(frame.get('frame_index')) +
                     ' / PC ' + _address(frame.get('raw_pc')) + ' [' + str(frame.get('status')) + ']')
        lines.append('    근거: ' + _source(frame['source']))
    lines += ['', '관측된 인자와 지역값']
    if not overview['frame_values']:
        lines.append('  관측 정보 없음. 원본 변수명과 값의 전체 복원을 의미하지 않습니다.')
    for frame in overview['frame_values']:
        lines.append('  Goroutine ' + str(frame['goid']) + ' / 프레임 ' + str(frame['frame_index']) +
                     ' [' + str(frame['status']) + ']')
        for group in ('values', 'local_candidates', 'machine_values'):
            for value in frame[group]:
                lines.append('    ' + str(value.get('role', group)) + '[' + str(value.get('index', '?')) + '] = ' +
                             _display(value.get('value')) + ' [' + str(value.get('status')) + ']')
                lines.append('      위치: ' + _display(value.get('storage')) + ' / 해석 근거: ' +
                             _display(value.get('basis')) + ' / 포인터 근거: ' + _display(value.get('pointer_evidence')))
                lines.append('      원본: ' + _source(value['source']))
    lines += ['', '연결된 자원과 아티팩트']
    if not overview['resources']:
        lines.append('  복원된 참조 관계 없음. 자원 사용이 없었다는 의미는 아닙니다.')
    for item in overview['resources']:
        lines.append('  ' + item['category'] + ' / ' + item['kind'] + ' [' + item.get('status', 'unknown') + ']')
        lines.append('    객체: ' + _address(item.get('virtual_address')) + ' / 타입: ' + _display(item.get('type_name')))
        if item.get('name'):
            lines.append('    이름: ' + _display(item['name']))
        if item.get('interpretation'):
            lines.append('    해석: ' + _display(item['interpretation']))
        if 'value' in item:
            lines.append('    값: ' + _display(item['value']) + ' / 분류 근거: ' + _display(item.get('classification_basis')))
        for name, field in item['fields'].items():
            lines.append('    ' + name + ': ' + _display(field.get('value')) + ' [' + str(field.get('status')) + ']')
        lines.append('    원본: ' + _source(item['source']))
        for link in item['links']:
            scope = '정적 코드 참조' if link.get('basis') == 'static_code_owner' else (
                '수집 시점의 참조 관계' if link.get('context') else '참조 관계')
            lines.append('    연결: ' + scope + ' / ' + str(link.get('confidence', 'unknown')) + ' / 근거 ' +
                         _display(link.get('basis') or (link.get('context') or {}).get('basis')))
            lines.append('      ' + _display(link.get('context')) + ' / ' + _source(link['source']))
    lines += ['', '복원 범위와 근거']
    for name, coverage in overview['coverage'].items():
        lines.append('  ' + name + ': ' + str(coverage['status']) + ' ' + _display(coverage['issues']))
    for issue in overview['issues'] + (pseudo or {}).get('status', {}).get('issues', []):
        lines.append('  ' + str(issue))
    reason = record.get('fallback_reason') or (pseudo or {}).get('fallback_reason')
    if reason:
        lines.append('  Go 표현 제한: ' + str(reason))
    lines += ['  source_map.json: 코드 행에서 PC, IR, 원본 바이트 증거로 연결',
              '  assembly.txt와 cfg.json: 기계어 해석과 코드 수집 범위',
              '  ../../../evidence.json: 원본 바이트와 core 파일 오프셋',
              '  metadata.json의 overview: 위 관측값과 관계의 원본 참조']
    return '\n'.join(lines)
