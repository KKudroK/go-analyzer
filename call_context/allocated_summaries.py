"""Compatibility alias for reconstruction.call_context.allocated_summaries."""
from importlib import import_module as _import_module
import sys as _sys

_implementation = _import_module('reconstruction.call_context.allocated_summaries')
_sys.modules[__name__] = _implementation
