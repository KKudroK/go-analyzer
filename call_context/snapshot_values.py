"""Compatibility alias for the canonical implementation."""
import importlib
import sys
sys.modules[__name__] = importlib.import_module("reconstruction.call_context.snapshot_values")
