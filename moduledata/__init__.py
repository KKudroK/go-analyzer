"""Discover Go 1.26 amd64 moduledata prefixes and validate metadata links."""
from .models import ModuleCandidate, ModuleData, ModuleScan
from .parser import parse_moduledata
from .scanner import scan_moduledata

__all__ = ['parse_moduledata', 'scan_moduledata', 'ModuleCandidate', 'ModuleData', 'ModuleScan']
