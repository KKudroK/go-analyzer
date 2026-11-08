"""Profiles are selected explicitly, never inferred from pclntab magic."""
import json
from importlib.resources import files
from .models import RuntimeProfile, freeze

def load_profile(name):
    if name!='go1.26.0-linux-amd64': raise ValueError('unsupported runtime profile: '+str(name))
    p=json.loads(files('shared.runtime_state').joinpath('profiles',name+'.json').read_text())
    if (p['id']!=name or p['go_version']!='go1.26.0' or p['architecture']!='x86_64'
            or p['os']!='linux' or p['pointer_size']!=8 or p['byte_order']!='little' or p['page_size']!=8192):
        raise ValueError('profile target mismatch')
    for layout in p['structs'].values():
        for field in layout['fields'].values():
            if field['size']<=0 or field['offset']<0 or field['offset']+field['size']>layout['size']:
                raise ValueError('profile field outside structure')
    return RuntimeProfile(name,p['architecture'],8,8192,freeze(p['structs']),freeze(p['constants']),freeze(p['evidence']))
