"""Compatibility alias; implementation lives in runtime_recovery.goroutine_recovery.goroutines."""
from importlib import import_module as _import_module
import sys as _sys

_implementation = _import_module('runtime_recovery.goroutine_recovery.goroutines')
_sys.modules[__name__] = _implementation
