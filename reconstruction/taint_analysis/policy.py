"""Strict policy syntax; selectors are resolved against the complete catalog."""
import hashlib,json
from reconstruction.instruction_ir.registers import CANONICAL
PROFILE='go1.26.0-linux-amd64'

def integer(value,*,signed=False):
    if isinstance(value,str):value=int(value,0)
    if type(value) is not int or not (-(1<<63) if signed else 0)<=value<(1<<64):raise ValueError('invalid policy integer')
    return value

def selector(value):
    if not isinstance(value,dict):raise ValueError('policy function selector must be an object')
    if set(value)=={'name'}:
        if not isinstance(value['name'],str) or not value['name'] or len(value['name'])>4096:raise ValueError('invalid function name')
    elif set(value) in ({'module_address','function_index'},{'module_address','function_index','entry_pc'}):
        for v in value.values():integer(v)
    else:raise ValueError('use unique name or exact module/function selector')

def location(value):
    if not isinstance(value,dict):raise ValueError('policy location must be an object')
    kind=value.get('kind')
    allowed={'kind'}
    if kind=='register':
        allowed|={'name'}
        if value.get('name') not in CANONICAL:raise ValueError('unknown canonical register')
    elif kind in ('argument','result'):
        allowed|={'index','component','projection','size'}
        index=value.get('index')
        if type(index) is not int or not -1<=index<=4096:raise ValueError('invalid ABI member index')
        if value.get('projection','value') not in ('value','payload'):raise ValueError('invalid ABI projection')
        if 'component' in value and not isinstance(value['component'],str):raise ValueError('invalid ABI component')
        if value.get('projection')=='payload' and 'size' not in value:raise ValueError('payload requires explicit bounded size')
    elif kind=='memory':
        allowed|={'base','register','address','offset','size'}
        if value.get('base') not in ('entry_sp','register','absolute'):raise ValueError('invalid memory base')
        if value['base']=='register' and value.get('register') not in CANONICAL:raise ValueError('invalid memory base register')
        if value['base']=='absolute':integer(value.get('address'))
        if 'offset' in value:integer(value['offset'],signed=True)
    elif kind not in ('store_value','store_address'):raise ValueError('unsupported policy location')
    if set(value)-allowed:raise ValueError('unknown policy location fields')
    if kind=='memory' or 'size' in value:
        if not 1<=integer(value.get('size'))<=65536:raise ValueError('policy memory size must be 1..65536')

def validate_policy(policy):
    if not isinstance(policy,dict) or type(policy.get('schema_version')) is not int or policy.get('schema_version')!=1 or policy.get('profile')!=PROFILE:raise ValueError('unsupported taint-policy schema/profile')
    if set(policy)-{'schema_version','profile','sources','sinks','sanitizers','scope'}:raise ValueError('unknown taint-policy fields')
    if policy.get('scope','interprocedural') not in ('local','interprocedural'):raise ValueError('invalid policy scope')
    ids=set();count=0
    for group in ('sources','sinks','sanitizers'):
        rows=policy.get(group,[])
        if not isinstance(rows,list):raise ValueError('policy rules must be arrays')
        count+=len(rows)
        if count>4096:raise ValueError('policy rule limit')
        for rule in rows:
            allowed={'id','function','point','pc','location','label'} if group=='sources' else {'id','function','point','pc','location','labels','flow'} if group=='sinks' else {'id','function','point','pc','location','labels','verification','conditions'}
            if not isinstance(rule,dict) or set(rule)-allowed:raise ValueError('unknown policy rule fields')
            ident=rule.get('id')
            if not isinstance(ident,str) or not ident or len(ident)>128 or ident in ids:raise ValueError('policy rule IDs must be unique short strings')
            ids.add(ident);selector(rule.get('function'));location(rule.get('location'))
            if rule.get('point') not in ('entry','return','call_before','call_after','store'):raise ValueError('unsupported policy point')
            if 'pc' in rule:integer(rule['pc'])
            if rule['location']['kind'].startswith('store_') and rule['point']!='store':raise ValueError('store locations require store point')
            if group=='sources':
                if not isinstance(rule.get('label'),str) or not rule['label'] or len(rule['label'])>128:raise ValueError('invalid source label')
            else:
                labels=rule.get('labels',[])
                if not isinstance(labels,list) or any(not isinstance(x,str) or not x or len(x)>128 for x in labels):raise ValueError('invalid rule labels')
            if group=='sinks' and rule.get('flow','data') not in ('data','address','any'):raise ValueError('invalid sink flow channel')
            if group=='sanitizers':
                if rule['point']!='call_after':raise ValueError('sanitizers apply only at call_after')
                proof=rule.get('verification',{})
                if not isinstance(proof,dict) or set(proof)!={'profile','ir_sha256'} or proof['profile']!=PROFILE:raise ValueError('sanitizer requires pinned profile and IR digest')
                digest=proof['ir_sha256']
                if not isinstance(digest,str) or len(digest)!=64 or any(c not in '0123456789abcdef' for c in digest):raise ValueError('invalid IR digest')
                conditions=rule.get('conditions')
                if not isinstance(conditions,list) or len(conditions)>64:raise ValueError('sanitizer requires explicit conditions array')
                for c in conditions:
                    if not isinstance(c,dict) or set(c)!={'location','equals'}:raise ValueError('invalid sanitizer condition')
                    location(c['location']);integer(c['equals'])
    if not policy.get('sources') or not policy.get('sinks'):raise ValueError('policy needs at least one source and sink')
    return policy

def body_digest(ir,evidence):
    if not ir.status.processing:return None
    rows=[]
    for ins in ir.instructions:
        record=evidence.get(ins.evidence)
        if not record or record.get('session_token')!=ir.session_token or record.get('pc')!=ins.pc or tuple(record.get('identity',()))!=ir.identity:return None
        raw=record.get('bytes_hex','')
        try:
            if len(bytes.fromhex(raw))!=ins.size:return None
        except ValueError:return None
        rows.append([ins.pc-ir.function['entry_pc'],ins.size,raw])
    return hashlib.sha256(json.dumps(rows,separators=(',',':')).encode()).hexdigest() if rows else None
