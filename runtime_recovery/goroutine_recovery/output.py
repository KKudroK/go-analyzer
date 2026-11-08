"""Compatibility alias; implementation lives in presentation.renderers.goroutine_recovery."""
from importlib import import_module as _import_module
import sys as _sys

_implementation = _import_module('presentation.renderers.goroutine_recovery')
_sys.modules[__name__] = _implementation
