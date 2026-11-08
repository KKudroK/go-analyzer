"""Compatibility alias; implementation lives in runtime_discovery.moduledata.layout."""
from importlib import import_module as _import_module
import sys as _sys

_implementation = _import_module('runtime_discovery.moduledata.layout')
_sys.modules[__name__] = _implementation
