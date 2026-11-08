"""Import-path comparisons without consulting the analyst's filesystem."""
import json
import posixpath
from functools import lru_cache
from importlib.resources import files


def normalize(path):
    return posixpath.normpath(path.replace('\\','/')) if path else ''


def prefix_match(path,prefix):
    path,prefix=normalize(path),normalize(prefix).rstrip('/')
    return path==prefix or path.startswith(prefix+'/')


@lru_cache(maxsize=1)
def inventory():
    return json.loads(files('application.analysis_scope').joinpath('data/go1.26.0-packages.json').read_text())


def package_candidates(name,known=()):
    if not name or name.startswith(('go:','type:')):return []
    # Ignore all generic arguments while locating import-path separators.
    depth=0;slashes=[];dots=[]
    for i,c in enumerate(name):
        if c=='[':depth+=1
        elif c==']':
            depth-=1
            if depth<0:return []
        elif not depth:
            if c=='/':slashes.append(i)
            elif c=='.':dots.append(i)
    if depth:return []
    last_slash=max(slashes,default=-1)
    candidates=[name[:i] for i in dots if i>last_slash]
    recognized=[p for p in known if p in candidates]
    if recognized:return [max(recognized,key=len)]
    # Dotted version import paths are ambiguous without an inventory/module anchor.
    if len(candidates)>1 and candidates[1].rsplit('.',1)[-1].startswith('v') and candidates[1].rsplit('.',1)[-1][1:].isdigit():
        return candidates[:2]
    return candidates[:1]
