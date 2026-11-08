"""Legacy facade for object_linking.object_context."""
from importlib import import_module as _import_module

_implementation = _import_module('object_linking.object_context')
for _name, _value in vars(_implementation).items():
    if not _name.startswith("__") or _name == "__all__":
        globals()[_name] = _value

def __getattr__(name):
    return getattr(_implementation, name)
