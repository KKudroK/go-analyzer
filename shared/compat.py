"""Preserve canonical module identity for legacy import paths."""
from importlib import import_module
import sys


def alias_module(alias, target):
    """Keep aliases and their canonical modules the same object."""
    sys.modules[alias] = import_module(target)
