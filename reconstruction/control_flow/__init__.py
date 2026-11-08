"""Captured machine-code control flow; no execution-history inference."""
from .models import GraphLimits, GraphBudget, ControlFlowReport

__all__ = ['GraphLimits', 'GraphBudget', 'ControlFlowReport', 'recover_control_flow']


def __getattr__(name):
    # Import the optional controller only when requested; models remain independent.
    if name == 'recover_control_flow':
        from application.control_flow_recovery import recover_control_flow
        return recover_control_flow
    raise AttributeError(name)
