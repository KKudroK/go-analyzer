"""Compatibility alias; implementation lives in reconstruction.taint_analysis.solve."""
from importlib import import_module as _import_module
import sys as _sys

_implementation = _import_module('reconstruction.taint_analysis.solve')
_sys.modules[__name__] = _implementation
