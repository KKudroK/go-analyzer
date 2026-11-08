"""Compatibility alias; implementation lives in reconstruction.go_pseudocode.evidence."""
from importlib import import_module as _import_module
import sys as _sys

_implementation = _import_module('reconstruction.go_pseudocode.evidence')
_sys.modules[__name__] = _implementation
