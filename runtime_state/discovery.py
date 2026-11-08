"""Compatibility alias; implementation lives in shared.runtime_state.discovery."""
from importlib import import_module as _import_module
import sys as _sys

_implementation = _import_module('shared.runtime_state.discovery')
_sys.modules[__name__] = _implementation
