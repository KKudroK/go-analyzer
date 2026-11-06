"""Read actual function ranges, preserving holes and file-offset provenance."""
from .models import CodeBytes

REJECTED_ANCHORS = frozenset(('func_entry_mismatch', 'invalid_func_offset',
    'ambiguous_function_ranges', 'ambiguous_module_ownership', 'invalid_moduledata',
    'ftab_not_sorted', 'text_range_outside_sections', 'nonexecutable_function'))


def extract_function_bytes(memory, function, *, budget):
    result = CodeBytes(function)
    ranges = function.get('code_ranges') or []
    entry = function.get('entry_pc')
    previous = -1
    try:
        if not ranges or type(entry) is not int or entry != ranges[0][0]:
            raise ValueError('missing_or_inconsistent_entry')
        for start, end in ranges:
            if (type(start) is not int or type(end) is not int
                    or not 0 <= start < end <= 1 << 64 or start < previous):
                raise ValueError('invalid_code_ranges')
            previous = end
            cursor = start
            while cursor < end:
                mapping = memory.find_mapping(cursor)
                if mapping is None or not mapping.executable:
                    raise ValueError('nonexecutable_code_range')
                cursor = min(end, mapping.end)
    except (ValueError, TypeError) as exc:
        result.issues.append(dict(code=str(exc), status='invalid'))
        return result

    result.requested_bytes = sum(end-start for start,end in ranges)
    meta = function.get('metadata')
    rejected = any(i.get('code') in REJECTED_ANCHORS for i in function.get('issues', []))
    if meta is not None and meta.get('entry_offset') != function.get('entry_offset'):
        rejected = True
    result.anchor_status = 'rejected' if rejected else 'ftab_only' if meta is None else 'consistent'
    for start, end in ranges:
        cursor = start
        while cursor < end:
            remaining = min(budget.limits.max_code_bytes_per_function-result.read_bytes,
                            budget.limits.max_code_bytes-budget.read_bytes)
            if remaining <= 0:
                result.unprocessed.append(dict(start=cursor, end=end, reason='code_byte_limit'))
                break
            amount = min(end-cursor, memory.max_read_size, remaining)
            data = memory.read_partial(cursor, amount)
            budget.read_bytes += amount
            result.read_bytes += amount
            result.fragments.extend(data.fragments)
            result.gaps.extend(data.gaps)
            cursor += amount
    return result
