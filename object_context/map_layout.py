"""Compatibility alias for object_linking.object_context.map_layout."""
from importlib import import_module as _import_module
import sys as _sys
_sys.modules[__name__] = _import_module('object_linking.object_context.map_layout')
