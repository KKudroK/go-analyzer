"""Evidence-backed Go-like scalar expressions, with complete machine fallback."""
__all__ = ['recover_go_pseudocode']


def __getattr__(name):
    if name == 'recover_go_pseudocode':
        from application.go_pseudocode_recovery import recover_go_pseudocode
        return recover_go_pseudocode
    raise AttributeError(name)
