"""Compatibility alias; implementation lives in runtime_discovery.pcheader.parser."""
from importlib import import_module as _import_module
import sys as _sys

_implementation = _import_module('runtime_discovery.pcheader.parser')
_sys.modules[__name__] = _implementation
