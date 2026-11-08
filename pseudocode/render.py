"""Compatibility alias; implementation lives in reconstruction.pseudocode.render."""
from importlib import import_module as _import_module
import sys as _sys

_implementation = _import_module('reconstruction.pseudocode.render')
_sys.modules[__name__] = _implementation
