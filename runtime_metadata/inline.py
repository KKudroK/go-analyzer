"""Compatibility alias."""
from importlib import import_module
import sys
sys.modules[__name__]=import_module('runtime_recovery.runtime_metadata.inline')
