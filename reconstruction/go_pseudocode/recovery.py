"""Compatibility alias for application.go_pseudocode_recovery."""
from importlib import import_module as _import_module
import sys as _sys

_sys.modules[__name__] = _import_module('application.go_pseudocode_recovery')
