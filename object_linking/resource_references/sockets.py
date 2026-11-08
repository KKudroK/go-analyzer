"""Go 1.26 net.netFD endpoints and HTTP connection cache host observations.

Sources: src/net/{fd_posix,tcpsock,udpsock,unixsock,ipsock}.go,
src/net/http/transport.go. Host cache keys are not a DNS or peer assertion.
"""
from ipaddress import ip_address


def endpoint(index, root, path):
    row=index.observe(root,path)
    if row['status'] not in ('valid','partial'):return row
    view=index.views[row['view_id']];ident=view['id']
    if index.matches(view,'net.UnixAddr','net'):
        name=index.text(ident,('Name',));network=index.text(ident,('Net',))
        parts=[name,network];value=dict(family='unix',path=name['value'],network=network['value'])
    elif any(index.matches(view,n,'net') for n in ('net.TCPAddr','net.UDPAddr','net.IPAddr')):
        ip=index.sequence(ident,('IP',),bytes_only=True,limit=16)
        zone=index.text(ident,('Zone',));parts=[ip,zone]
        raw=ip['value'];host=None
        valid=ip['status']=='valid' and isinstance(raw,list) and len(raw) in (0,4,16)
        if valid and raw:
            parsed=ip_address(bytes(raw));host=str(getattr(parsed,'ipv4_mapped',None) or parsed)
        port=None
        if view['type_name']!='net.IPAddr':
            port=index.integer(ident,('Port',),maximum=65535);parts.append(port)
            valid=valid and port['status']=='valid'
        if not valid:
            row.update(value=None,status='partial',reason='endpoint_address_or_port_unavailable')
            row['components']=dict(ip=ip,zone=zone,port=port);return row
        value=dict(family='ip',host=host,wildcard=not raw,port=port['value'] if port else None,zone=zone['value'])
    else:
        row.update(value=None,status='unavailable',reason='unsupported_endpoint_type');return row
    confirmed=index.package_confirmed(view,'net')
    row['evidence_refs']=index.combined_refs(row['source_views'],[row]+parts)
    row.update(value=value,status='valid' if confirmed and row['status']=='valid' and all(p['status']=='valid' for p in parts) else 'partial',
        source_views=list(dict.fromkeys(row['source_views']+[v for p in parts for v in p['source_views']])))
    if not confirmed:row['reason']='package_identity_unconfirmed'
    return row


def extract_sockets(index):
    rows=[]
    for view in index.named('net.netFD','net'):
        k=view['id']
        fields=dict(fd=index.integer(k,('pfd','Sysfd'),minimum=-1),network=index.text(k,('net',)),
                    local=endpoint(index,k,('laddr',)),remote=endpoint(index,k,('raddr',)))
        rows.append(index.record('socket',view,fields,package='net',peer_verified=False))
        if len(rows)>index.max_records:break
    for view in index.named('http.persistConn','net/http'):
        host=index.text(view['id'],('cacheKey','addr'))
        row=index.record('socket_host',view,dict(host=host),package='net/http',
            host_basis='stored_HTTP_connection_cache_key; may_be_proxy_or_unused',peer_verified=False)
        rows.append(row)
        if len(rows)>index.max_records:break
    return index.report(rows,scope='user_memory_socket_and_host_references; no_kernel_or_DNS_validation')
