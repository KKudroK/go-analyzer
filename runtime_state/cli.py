"""Compatibility alias; implementation lives in presentation.runtime_cli."""
from importlib import import_module as _import_module
import sys as _sys

_implementation = _import_module('presentation.runtime_cli')
_sys.modules[__name__] = _implementation
