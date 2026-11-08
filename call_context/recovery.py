"""Compatibility alias; implementation lives in reconstruction.call_context.recovery."""
from importlib import import_module as _import_module
import sys as _sys

_implementation = _import_module('reconstruction.call_context.recovery')
_sys.modules[__name__] = _implementation
