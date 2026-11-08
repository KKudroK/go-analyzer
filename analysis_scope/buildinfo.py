"""Compatibility alias; implementation lives in application.analysis_scope.buildinfo."""
from importlib import import_module as _import_module
import sys as _sys

_implementation = _import_module('application.analysis_scope.buildinfo')
_sys.modules[__name__] = _implementation
