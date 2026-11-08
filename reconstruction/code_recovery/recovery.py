"""Coordinate bounded code recovery with independent PC evidence."""
from runtime_recovery.runtime_metadata import Limits, recover_functions, recover_pc_metadata, lookup_pcs
from .models import CodeLimits, CodeBudget, FunctionCode, CodeRecoveryReport
from .extract import extract_function_bytes
from .disassemble import CapstoneDecoder, decode_function_bytes

EXPECTED_UNAVAILABLE = frozenset(('stream_absent','unknown_value','unknown_line',
    'unknown_compilation_unit','unknown_file_offset','uncovered_pc'))


from runtime_recovery.runtime_metadata.ranges import ambiguous_function_ranges as _ambiguous_ranges


def _annotate(item, report, pc_function):
    if item.code.anchor_status == 'rejected':
        item.pc_metadata = dict(status='invalid', streams={},
                                issues=[dict(code='anchor_rejected', status='invalid')])
        return
    # Keep stream-level failures even when every instruction falls in a valid
    # prefix. Do not duplicate the full interval maps in the code report.
    if pc_function is None:
        item.pc_metadata = dict(status='partial', streams={},
                                issues=[dict(code='missing_pc_function', status='partial')])
    else:
        item.pc_metadata = dict(status=pc_function['status'], issues=pc_function['issues'],
            streams={kind:{k:v for k,v in stream.items() if k != 'intervals'}
                     for kind,stream in pc_function['streams'].items()})
    cache = {}
    item.annotation_complete = (bool(item.decoded.instructions) and pc_function is not None
        and not pc_function['issues']
        and all(s['status'] in ('valid','absent') and not s['issues']
                for s in pc_function['streams'].values()))
    for row,query in zip(item.decoded.instructions,
                         lookup_pcs(report,(r['address'] for r in item.decoded.instructions))):
        fields = query.fields
        identity_ok = query.function is not None and query.function['index'] == item.code.function['index']
        ok = identity_ok and bool(fields) and all(
            f['status'] == 'valid' or f['status'] == 'unavailable' and f['reason'] in EXPECTED_UNAVAILABLE
            for f in fields.values())
        ok = ok and (query.inline.get('status')=='valid' or query.inline.get('status')=='unavailable' and query.inline.get('reason')=='uncovered_pc')
        item.annotation_complete = item.annotation_complete and ok
        # A stream interval owns its field dictionary. Intern unchanged field
        # combinations so repeated instructions need only an annotation index.
        inline=query.inline
        inline_key=(inline.get('status'),inline.get('reason'),tuple((f['inline_index'],id(f['source_file']),id(f['source_line'])) for f in inline.get('frames',())))
        key = (query.reason,tuple((name,id(value)) for name,value in fields.items()),inline_key)
        if key not in cache:
            coverage = ('uncovered' if any(f['reason']=='uncovered_pc' for f in fields.values())
                        else 'available' if fields and all(f['status']=='valid' for f in fields.values())
                        else 'unavailable')
            cache[key] = len(item.annotations)
            item.annotations.append(dict(fields=fields, inline=inline, coverage=coverage,
                                         status=query.status, reason=query.reason,
                                         processing_complete=bool(ok)))
        row['annotation_index'] = cache[key]


def recover_modules(memory, module_addresses, *, function_addresses=None, function_names=None,
                    limits=None, metadata_limits=None):
    """Batch modules with shared budgets, ownership checks and selector accounting."""
    limits,metadata_limits = limits or CodeLimits(), metadata_limits or Limits()
    addresses = set(function_addresses or [])
    names = set(function_names or [])
    if any(type(a) is not int or not 0 <= a < 1 << 64 for a in addresses):
        raise ValueError('function addresses must be inside the 64-bit address space')
    if any(not isinstance(n,str) or not n for n in names):
        raise ValueError('function names must be nonempty strings')
    decoder,budget = CapstoneDecoder(),CodeBudget(limits)
    inputs = [recover_functions(memory,a,limits=metadata_limits) for a in dict.fromkeys(module_addresses)]
    ambiguous = _ambiguous_ranges(inputs)
    matched_names,matched_addresses = set(),set()
    reports = []
    for source in inputs:
        pc = recover_pc_metadata(memory,source.module_address,limits=metadata_limits)
        pc_functions = {fn['index']:fn for fn in pc.functions}
        report = CodeRecoveryReport(source.module_address,
            dict(pid=memory.pid,starttime=memory.starttime,capture_complete=memory.capture_complete),
            decoder.version,source.complete and pc.complete)
        report.issues.extend(source.issues)
        report.issues.extend(pc.issues)
        before_read,before_instructions = budget.read_bytes,budget.instructions
        for fn in source.records:
            if fn['name'] in names:matched_names.add(fn['name'])
            if fn['entry_pc'] in addresses:matched_addresses.add(fn['entry_pc'])
            if (names or addresses) and fn['name'] not in names and fn['entry_pc'] not in addresses:
                continue
            if (source.module_address,fn['index']) in ambiguous:
                fn = dict(fn,status='invalid',issues=fn['issues']+[
                    dict(code='ambiguous_function_ranges',status='invalid')])
            code = extract_function_bytes(memory,fn,budget=budget)
            decoded = decode_function_bytes(code,decoder=decoder,budget=budget)
            item = FunctionCode(code,decoded)
            _annotate(item,pc,pc_functions.get(fn['index']))
            report.functions.append(item)
        report.usage = dict(read_bytes=budget.read_bytes-before_read,
                            instructions=budget.instructions-before_instructions, limits=vars(limits))
        reports.append(report)
    unmatched = ([dict(kind='name',value=n) for n in sorted(names-matched_names)]
                 + [dict(kind='address',value=a) for a in sorted(addresses-matched_addresses)])
    for report in reports:report.unmatched_selectors = unmatched
    return reports


def recover_code(memory, module_address, *, function_addresses=None, function_names=None,
                 limits=None, metadata_limits=None):
    return recover_modules(memory,[module_address],function_addresses=function_addresses,
                           function_names=function_names,limits=limits,metadata_limits=metadata_limits)[0]
