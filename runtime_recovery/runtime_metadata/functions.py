"""Go 1.26 runtime/runtime2.go _func and runtime/symtab.go functab decoding."""
import struct
from dataclasses import replace

from runtime_discovery.moduledata import parse_moduledata
from .models import Limits, RecoveryReport
from .reader import Reader, DecodeError, require, add_issue, slice_bounds


_SOURCE_TABLE_CHECKS = frozenset(
    f'{check}:{name}' for name in ('funcnametab', 'cutab', 'filetab')
    for check in ('slice', 'slice_mapping', 'table_address', 'table_extent'))


def function_candidate_usable(candidate):
    """Isolate name/source-table damage without accepting unrelated module failures."""
    failures = {c.name for c in candidate.checks if c.status == 'fail'}
    return candidate.status != 'invalid' or bool(failures) and failures <= _SOURCE_TABLE_CHECKS


def source_table_bounds(candidate, name):
    """Never use a descriptor that failed its link, mapping, or extent checks."""
    require(name in ('funcnametab', 'cutab', 'filetab'), 'not_a_source_table')
    descriptor = candidate.module.slice(name)
    address = candidate.address + descriptor.offset
    gaps = tuple(replace(g, start=max(address, g.start), end=min(address+24, g.end))
                 for g in candidate.prefix_read.gaps if g.start < address+24 and address < g.end)
    require(descriptor.complete, 'missing_'+name, status='partial', address=address, size=24, gaps=gaps)
    failures = [c.name for c in candidate.checks
                if c.status == 'fail' and c.name in _SOURCE_TABLE_CHECKS and c.name.endswith(':'+name)]
    require(not failures, 'invalid_'+name, address=address, size=24)
    return slice_bounds(candidate.module, name)


class TextMap:
    def __init__(self, memory, candidate):
        self.memory = memory
        module = candidate.module
        sections = module.slice('textsectmap')
        require(sections.complete, 'missing_textsectmap', status='partial')
        if sections.length > 1:
            require(len(candidate.text_sections) == sections.length, 'missing_text_sections', status='partial')
            self.sections = [(s.vaddr, s.end, s.baseaddr) for s in candidate.text_sections]
        else:
            text, end = module.scalar('text'), module.scalar('etext')
            require(text is not None and end is not None, 'missing_text_bounds', status='partial')
            self.sections = [(0, end-text, text)]

    def pc(self, offset, *, terminal=False):
        for i, (lo, hi, base) in enumerate(self.sections):
            if lo <= offset < hi or terminal and i == len(self.sections)-1 and offset == hi:
                return base+offset-lo
        raise DecodeError('text_offset_outside_sections')

    def ranges(self, lo, hi):
        require(lo <= hi, 'ftab_not_sorted')
        cursor, ranges = lo, []
        for start, end, base in self.sections:
            if end <= cursor or start >= hi:
                continue
            require(start <= cursor, 'logical_text_gap')
            stop = min(hi, end)
            ranges.append([base+cursor-start, base+stop-start])
            cursor = stop
        require(cursor == hi, 'text_range_outside_sections')
        for start, end in ranges:
            cursor = start
            while cursor < end:
                mapping = self.memory.find_mapping(cursor)
                require(mapping is not None and mapping.flags & 1, 'nonexecutable_function', address=cursor)
                cursor = min(end, mapping.end)
        return ranges


def recover_functions(memory, module_address, *, limits=None):
    limits = limits or Limits()
    candidate = parse_moduledata(memory, module_address)
    module = candidate.module
    result = RecoveryReport('functions', module_address, None, [], [], candidate.status)
    reader = Reader(memory, limits)
    try:
        require(function_candidate_usable(candidate), 'invalid_moduledata')
        require(candidate.header is not None and candidate.header.header_valid,
                'missing_pcheader', status='partial')
        count = candidate.header.header.nfunc
        result.expected_count = count
        pcln = slice_bounds(module, 'pclntable')
        try:
            names = source_table_bounds(candidate, 'funcnametab')
        except DecodeError as exc:
            names = exc
        pctab = slice_bounds(module, 'pctab')
        try:
            cutab = source_table_bounds(candidate, 'cutab')
        except DecodeError as exc:
            cutab = exc
        ftab = slice_bounds(module, 'ftab')
        require(ftab[0] == pcln[0] and module.slice('ftab').length == count+1, 'ftab_link')
        text = TextMap(memory, candidate)
        if count > limits.max_functions:
            result.issues.append(DecodeError('function_limit', status='partial').issue)
        for index in range(min(count, limits.max_functions)):
            record = dict(index=index, status='valid', name=None, entry_pc=None,
                          code_ranges=[], metadata=None, issues=[])
            result.records.append(record)
            try:
                # The final sentinel contains only entryoff, so read 12 bytes here.
                entry, funcoff, end = struct.unpack('<III', reader.read(ftab[0]+index*8, 12, pcln))
                record.update(entry_offset=entry, end_offset=end, func_offset=funcoff)
                record['entry_pc'] = text.pc(entry)
                record['code_ranges'] = text.ranges(entry, end)
                require(funcoff % 4 == 0 and count*8+4 <= funcoff
                        and funcoff+44 <= pcln[1]-pcln[0], 'invalid_func_offset')
                address = pcln[0]+funcoff
                record['func_address'] = address
                raw = reader.read(address, 44, pcln)
                fields = struct.unpack('<IiiIIIII IiBBBB'.replace(' ', ''), raw)
                keys = ('entry_offset','name_offset','args_size','deferreturn','pcsp','pcfile','pcln',
                        'npcdata','cu_offset','start_line','func_id','flags','padding','nfuncdata')
                meta = dict(zip(keys, fields))
                record['metadata'] = meta
                require(meta['entry_offset'] == entry, 'func_entry_mismatch')
                # A name failure does not erase independently decoded metadata.
                try:
                    if isinstance(names, DecodeError):
                        raise names
                    require(0 <= meta['name_offset'] < names[1]-names[0], 'invalid_name_offset')
                    record['name'] = reader.cstring(names[0]+meta['name_offset'], names)
                    require(bool(record['name']), 'empty_function_name')
                except DecodeError as exc:
                    add_issue(record, exc)
                for name in ('pcsp','pcfile','pcln'):
                    require(meta[name] == 0 or meta[name] < pctab[1]-pctab[0], 'invalid_'+name)
                if meta['cu_offset'] != 0xffffffff:
                    if isinstance(cutab, DecodeError):
                        add_issue(record, cutab)
                    else:
                        require(meta['cu_offset']*4 < cutab[1]-cutab[0], 'invalid_cu_offset')
                n = meta['npcdata']+meta['nfuncdata']
                require(n <= limits.max_members, 'auxiliary_limit', status='partial')
                raw = reader.read(address+44, n*4, pcln)
                values = [v[0] for v in struct.iter_unpack('<I', raw)]
                pcdata, funcdata = values[:meta['npcdata']], values[meta['npcdata']:]
                record['pcdata_offsets'] = pcdata
                record['funcdata_offsets'] = funcdata
                require(all(v == 0 or v < pctab[1]-pctab[0] for v in pcdata), 'invalid_pcdata_offset')
                gofunc, epclntab = module.scalar('gofunc'), module.scalar('epclntab')
                require(gofunc is not None and epclntab is not None, 'missing_funcdata_bounds', status='partial')
                require(all(v == 0xffffffff or gofunc+v < epclntab for v in funcdata), 'invalid_funcdata_offset')
                record['funcdata_addresses'] = [None if v == 0xffffffff else gofunc+v for v in funcdata]
            except DecodeError as exc:
                add_issue(record, exc)
                if exc.issue['code'] == 'read_budget':
                    result.issues.append(exc.issue)
                    break
    except DecodeError as exc:
        result.issues.append(exc.issue)
    result.read_bytes = reader.used
    return result
