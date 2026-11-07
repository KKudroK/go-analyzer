"""Optional advanced analysis. Keep imports lazy for metadata-only users."""
def analyze_code(*args,**kwargs):
    from .recovery import analyze_code as recover
    return recover(*args,**kwargs)
__all__=['analyze_code']
