"""Compatibility alias; implementation lives in reconstruction.instruction_ir.amd64."""
from importlib import import_module as _import_module
import sys as _sys

_implementation = _import_module('reconstruction.instruction_ir.amd64')
_sys.modules[__name__] = _implementation
