"""Compatibility alias; implementation lives in reconstruction.code_recovery.disassemble."""
from importlib import import_module as _import_module
import sys as _sys

_implementation = _import_module('reconstruction.code_recovery.disassemble')
_sys.modules[__name__] = _implementation
