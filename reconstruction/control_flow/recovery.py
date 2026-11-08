"""Compatibility alias for application.control_flow_recovery."""
from importlib import import_module as _import_module
import sys as _sys
_implementation = _import_module('application.control_flow_recovery')
_sys.modules[__name__] = _implementation
