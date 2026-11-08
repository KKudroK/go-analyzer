"""Passive network clues. Format matches do not establish traffic or C2 intent."""
import re
from ipaddress import ip_address
from urllib.parse import urlsplit
from .payloads import payload, headers

URL=re.compile(r'(?i)\b(?:https?|wss?|ftp)://[^\s<>"\x00]{1,4096}')
DOMAIN=re.compile(r'(?<![\w.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}(?![\w.-])')
IP=re.compile(r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])|(?<![\w:])[0-9A-Fa-f:]*:[0-9A-Fa-f:]+(?![\w:])')


def extract_network(index):
    rows=[]
    for view in index.named('url.URL','net/url'):
        fields={f:index.text(view['id'],(f,)) for f in ('Scheme','Host','Path','RawPath','RawQuery','Fragment','Opaque')}
        rows.append(index.record('url_object',view,fields,package='net/url',traffic_proven=False))
        if len(rows)>index.max_records:break
    for name,kind in [('http.Request','http_request'),('http.Response','http_response')]:
        for view in index.named(name,'net/http'):
            k=view['id']
            fields=dict(headers=headers(index,k),body=payload(index,k,('Body',)))
            if kind=='http_request':
                fields.update({f:index.text(k,(f,)) for f in ('Method','Host','RequestURI')})
                for f in ('Scheme','Host','Path','RawQuery'):fields['URL.'+f]=index.text(k,('URL',f))
            else:
                fields.update(status_code=index.integer(k,('StatusCode',),maximum=999),status_text=index.text(k,('Status',)))
            rows.append(index.record(kind,view,fields,package='net/http',traffic_proven=False))
            if len(rows)>index.max_records:break
    for view in index.named('http.persistConn','net/http'):
        rows.append(index.record('http_connection_buffers',view,
            dict(read_buffer=payload(index,view['id'],('br',)),write_buffer=payload(index,view['id'],('bw',))),
            package='net/http',traffic_proven=False))
        if len(rows)>index.max_records:break
    for view in index.views.values():
        if not index.take() or len(rows)>index.max_records:break
        if not view or view.get('kind')!='string' or view.get('status')=='invalid':continue
        text=(view.get('value') or {}).get('text')
        if not isinstance(text,str):continue
        truncated=len(text)>16384;text=text[:16384]
        for kind,pattern in [('url_candidate',URL),('ip_candidate',IP),('domain_candidate',DOMAIN)]:
            for match in pattern.finditer(text):
                if not index.take() or len(rows)>index.max_records:break
                value=match.group();components=None
                if kind=='ip_candidate':
                    try:components=dict(normalized=str(ip_address(value)))
                    except ValueError:continue
                if kind=='url_candidate':
                    try:
                        u=urlsplit(value)
                        if not u.hostname:continue
                        components=dict(scheme=u.scheme,host=u.hostname,port=u.port,path=u.path)
                    except ValueError:continue
                row=index.record(kind,view,{},confidence='candidate',traffic_proven=False)
                row.update(id=kind+':'+view['id']+':'+str(match.start()),value=value,components=components,
                    string_byte_offset=len(text[:match.start()].encode('utf-8')),matched_bytes=len(value.encode('utf-8')),
                    classification_basis='string_format_only',authentication_classification='not_requested')
                if truncated:row['status']='partial';row['issues'].append('string_scan_limit')
                rows.append(row)
    return index.report(rows,scope='typed_URL_HTTP_objects_retained_buffers_and_string_format_candidates; no_network_requests_or_C2_verdict')
