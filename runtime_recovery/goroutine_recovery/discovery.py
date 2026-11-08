from shared.runtime_state.census import find_slices
from .goroutines import parse_g

def find_allgs(memory,modules,*,profile,budget,address=None,fallback=False):
    return find_slices(memory,modules,profile=profile,budget=budget,address=address,
                       parse_record=parse_g,kind='goroutines',fallback=fallback)
