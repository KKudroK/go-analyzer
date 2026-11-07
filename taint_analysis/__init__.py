"""Explicit-flow candidates over session-bound static machine data flow."""
def analyze_taint(*args,**kwargs):
    from .solve import analyze_taint as run
    return run(*args,**kwargs)
