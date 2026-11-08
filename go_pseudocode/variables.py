"""Compatibility alias; implementation lives in reconstruction.go_pseudocode.variables."""
from importlib import import_module as _import_module
import sys as _sys

_implementation = _import_module('reconstruction.go_pseudocode.variables')
_sys.modules[__name__] = _implementation
