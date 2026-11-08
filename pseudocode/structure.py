"""Compatibility alias; implementation lives in reconstruction.pseudocode.structure."""
from importlib import import_module as _import_module
import sys as _sys

_implementation = _import_module('reconstruction.pseudocode.structure')
_sys.modules[__name__] = _implementation
