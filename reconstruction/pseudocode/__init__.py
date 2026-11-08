"""Auditable machine-level pseudocode, independent of a taint policy."""
def recover_pseudocode(*args,**kwargs):
    from .render import recover_pseudocode as recover
    return recover(*args,**kwargs)
