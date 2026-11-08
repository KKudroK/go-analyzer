"""Compatibility alias; implementation lives in reconstruction.control_flow.instructions."""
from importlib import import_module as _import_module
import sys as _sys

_implementation = _import_module('reconstruction.control_flow.instructions')
_sys.modules[__name__] = _implementation
