"""Semantic resource adapters consume one session's existing typed observations."""
from object_linking.resource_references.index import ViewIndex
from object_linking.resource_references.files import extract_files
from object_linking.resource_references.sockets import extract_sockets
from object_linking.resource_references.processes import extract_processes
from object_linking.resource_references.ipc import extract_ipc


def recover_resources(artifacts):
    types=(artifacts.get('runtime',{}).get('records') or {}).get('types',[])
    index=ViewIndex(artifacts.get('objects'),types)
    result={'files':extract_files(index),'sockets':extract_sockets(index),'processes':extract_processes(index)}
    result['ipc']=extract_ipc(index,result['files'],result['sockets'],artifacts.get('mappings',{}))
    return result


def recover_commands(artifacts, flow):
    from object_linking.resource_references.commands import extract_commands
    index=ViewIndex(artifacts.get('objects'),(artifacts.get('runtime',{}).get('records') or {}).get('types',[]))
    return extract_commands(index,flow or {},artifacts.get('goroutines',{}))


def recover_network(artifacts):
    from object_linking.resource_references.network import extract_network
    index=ViewIndex(artifacts.get('objects'),(artifacts.get('runtime',{}).get('records') or {}).get('types',[]))
    return extract_network(index)
