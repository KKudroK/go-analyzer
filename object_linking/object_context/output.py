"""Compatibility alias; implementation lives in presentation.renderers.object_context."""
from importlib import import_module as _import_module
import sys as _sys

_implementation = _import_module('presentation.renderers.object_context')
_sys.modules[__name__] = _implementation
