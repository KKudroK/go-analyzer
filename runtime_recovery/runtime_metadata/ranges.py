"""Common function interval ownership checks, independent of code decoding."""

def ambiguous_function_ranges(reports):
    intervals = sorted((a,b,(report.module_address,f['index']))
        for report in reports for f in report.records for a,b in f['code_ranges'] if a < b)
    ambiguous = set()
    end, owner = -1, None
    for start, stop, key in intervals:
        if start < end and key != owner:
            ambiguous.update((key,owner))
        if stop > end:
            end,owner = stop,key
    return ambiguous

