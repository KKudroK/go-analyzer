import argparse
from dataclasses import fields
from shared.runtime_state.models import RuntimeLimits

class ArgumentParser(argparse.ArgumentParser):
    def error(self,message):raise ValueError(message)

def parser_for(description):
    p=ArgumentParser(description=description)
    p.add_argument('--core',required=True);p.add_argument('--manifest',required=True)
    p.add_argument('--profile',required=True)
    p.add_argument('--moduledata-address',action='append',type=lambda s:int(s,0))
    p.add_argument('--fallback-writable',action='store_true',help='also search captured writable mappings outside module globals')
    p.add_argument('--format',choices=('text','json'),default='text')
    defaults=RuntimeLimits()
    for f in fields(RuntimeLimits):
        p.add_argument('--'+f.name.replace('_','-'),type=lambda s:int(s,0),default=getattr(defaults,f.name))
    return p

def limits_from(args):return RuntimeLimits(**{f.name:getattr(args,f.name) for f in fields(RuntimeLimits)})
