"""Compatibility alias for presentation.go_pseudocode.region_render."""
from importlib import import_module as _import_module
import sys as _sys

_sys.modules[__name__] = _import_module('presentation.go_pseudocode.region_render')
