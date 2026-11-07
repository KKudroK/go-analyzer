"""Evidence-backed Go-like scalar expressions, with complete machine fallback."""
def recover_go_pseudocode(*args,**kwargs):
    from .recovery import recover_go_pseudocode as recover
    return recover(*args,**kwargs)
