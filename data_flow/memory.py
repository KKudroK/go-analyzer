"""Compatibility alias; implementation lives in reconstruction.data_flow.memory."""
from importlib import import_module as _import_module
import sys as _sys

_implementation = _import_module('reconstruction.data_flow.memory')
_sys.modules[__name__] = _implementation
