"""Compatibility alias; implementation lives in shared.runtime_state.reader."""
from importlib import import_module as _import_module
import sys as _sys

_implementation = _import_module('shared.runtime_state.reader')
_sys.modules[__name__] = _implementation
