"""Semantic resource adapters consume one session's existing typed observations."""
from object_linking.resource_references.index import ViewIndex
from object_linking.resource_references.files import extract_files


def recover_resources(artifacts):
    types=(artifacts.get('runtime',{}).get('records') or {}).get('types',[])
    index=ViewIndex(artifacts.get('objects'),types)
    return {'files':extract_files(index)}
