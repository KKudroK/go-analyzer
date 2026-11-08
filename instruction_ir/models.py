"""Compatibility alias; implementation lives in reconstruction.instruction_ir.models."""
from importlib import import_module as _import_module
import sys as _sys

_implementation = _import_module('reconstruction.instruction_ir.models')
_sys.modules[__name__] = _implementation
