"""Legacy facade for shared.runtime_state."""
from importlib import import_module as _import_module

_implementation = _import_module('shared.runtime_state')
for _name, _value in vars(_implementation).items():
    if not _name.startswith("__") or _name == "__all__":
        globals()[_name] = _value

def __getattr__(name):
    return getattr(_implementation, name)
