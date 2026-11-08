"""Compatibility alias; implementation lives in application.code_analysis.output."""
from importlib import import_module as _import_module
import sys as _sys

_implementation = _import_module('application.code_analysis.output')
_sys.modules[__name__] = _implementation
