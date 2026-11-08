"""Compatibility alias; implementation lives in reconstruction.call_context.runtime_models."""
from importlib import import_module as _import_module
import sys as _sys

_implementation = _import_module('reconstruction.call_context.runtime_models')
_sys.modules[__name__] = _implementation
