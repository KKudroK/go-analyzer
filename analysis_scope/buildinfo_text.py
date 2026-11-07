"""Bounded Go build-info text and strconv-style quoted strings."""


def quoted(text):
    if not text or text[0] not in ('`','"'):raise ValueError('expected quoted string')
    if text[0]=='`':
        end=text.find('`',1)
        if end<0:raise ValueError('unterminated raw string')
        return text[1:end].replace('\r',''),end+1
    out=bytearray();i=1
    escapes={'a':7,'b':8,'f':12,'n':10,'r':13,'t':9,'v':11,'\\':92,'"':34}
    while i<len(text):
        ch=text[i];i+=1
        if ch=='"':return out.decode('utf-8','surrogateescape'),i
        if ch=='\n':raise ValueError('newline in quoted string')
        if ch!='\\':out.extend(ch.encode('utf-8'));continue
        if i>=len(text):break
        ch=text[i];i+=1
        if ch in escapes:out.append(escapes[ch]);continue
        if ch in 'x u U'.split():
            width={'x':2,'u':4,'U':8}[ch];digits=text[i:i+width]
            if len(digits)!=width or any(c not in '0123456789abcdefABCDEF' for c in digits):raise ValueError('bad hex escape')
            value=int(digits,16);i+=width
            if ch=='x':out.append(value)
            else:
                if value>0x10ffff or 0xd800<=value<=0xdfff:raise ValueError('invalid Unicode escape')
                out.extend(chr(value).encode('utf-8'))
        elif ch in '01234567':
            digits=ch+text[i:i+2]
            if len(digits)!=3 or any(c not in '01234567' for c in digits) or int(digits,8)>255:raise ValueError('bad octal escape')
            out.append(int(digits,8));i+=2
        else:raise ValueError('unknown escape')
    raise ValueError('unterminated quoted string')


def setting(text):
    if not text:raise ValueError('empty build setting')
    if text[0] in ('`','"'):
        key,n=quoted(text)
        if n>=len(text) or text[n]!='=':raise ValueError('missing setting equals')
        raw=text[n+1:]
    else:
        key,sep,raw=text.partition('=')
        if not sep or not key or any(c in key for c in '= \t\r\n"`'):raise ValueError('invalid setting key')
    if raw and raw[0] in ('`','"'):
        value,n=quoted(raw)
        if n!=len(raw):raise ValueError('trailing quoted value')
    else:
        if any(c in raw for c in ' \t\r\n"`'):raise ValueError('unquoted setting value')
        value=raw
    return dict(key=key,value=value)


def parse_modinfo(text,budget):
    if text and not text.endswith('\n'):raise ValueError('unterminated module info')
    result=dict(path='',main=None,deps=[],settings=[],unknown_lines=[])
    last=None
    for line in text.splitlines():
        budget.take('parsed_records')
        kind,sep,rest=line.partition('\t')
        if kind=='path' and sep:result['path']=rest
        elif kind in ('mod','dep','=>') and sep:
            fields=rest.split('\t')
            if len(fields) not in (2,3) or kind=='=>' and (len(fields)!=3 or last is None):
                raise ValueError('invalid module/replacement record')
            row=dict(path=fields[0],version=fields[1],sum=fields[2] if len(fields)==3 else '',replace=None)
            if not row['path']:raise ValueError('empty module path')
            if kind=='mod':result['main']=row;last=row
            elif kind=='dep':result['deps'].append(row);last=row
            else:last['replace']=row;last=None
        elif kind=='build' and sep:result['settings'].append(setting(rest))
        elif line:result['unknown_lines'].append(line)
    return result
