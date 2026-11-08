"""Standard Go 1.26 pcHeader profile, not an exact Go-version detector.

Layout: https://github.com/golang/go/blob/go1.26.0/src/runtime/symtab.go
Writer/ftab size: https://github.com/golang/go/blob/go1.26.0/src/cmd/link/internal/ld/pcln.go
"""
from memory_input import ProcessMemory

from .models import HeaderCandidate, PCHeader, TableReference

MAGIC = 0xfffffff1
MAGIC_BYTES = MAGIC.to_bytes(4, 'little')
HEADER_SIZE = 72
ADDRESS_LIMIT = 1 << 64


def validate_input_profile(memory):
    if memory.architecture != 'x86_64':
        raise ValueError('pcHeader profile currently supports Linux x86-64 only')
    if memory.max_read_size < HEADER_SIZE:
        raise ValueError('memory max_read_size must accommodate the 72-byte pcHeader')


def parse_pcheader(memory: ProcessMemory, address: int) -> HeaderCandidate:
    """Validate one candidate, preserving decode/coverage failures as evidence."""
    validate_input_profile(memory)
    if type(address) is not int or not 0 <= address < ADDRESS_LIMIT:
        raise ValueError('candidate address must be inside the 64-bit address space')
    if address + HEADER_SIZE > ADDRESS_LIMIT:
        result = memory.read_partial(address, ADDRESS_LIMIT-address)
        return HeaderCandidate(address, 'invalid', False, None, (),
                               ('header_address_overflow',), result)
    result = memory.read_partial(address, HEADER_SIZE)
    if not result.complete:
        return HeaderCandidate(address, 'unavailable', False, None, (),
                               ('header_bytes_unavailable',), result)
    raw = b''.join(f.data for f in result.fragments)
    issues = []
    magic = int.from_bytes(raw[:4], 'little')
    if magic != MAGIC:
        issues.append('invalid_magic')
    if raw[4:6] != b'\0\0':
        issues.append('nonzero_padding')
    if raw[6] != 1:
        issues.append('min_lc_mismatch')
    ptr_size = raw[7]
    if ptr_size != 8:
        issues.append('ptr_size_mismatch')
    if address % 8:
        issues.append('header_alignment')
    if issues:
        return HeaderCandidate(address, 'invalid', False, None, (), tuple(issues), result)

    # Read words using the validated pointer size, including both 64-bit counts.
    words = [int.from_bytes(raw[8+i*ptr_size:8+(i+1)*ptr_size], 'little', signed=(i == 0))
             for i in range(8)]
    header = PCHeader(address, magic, raw[4], raw[5], raw[6], ptr_size, *words)
    if header.nfunc <= 0:
        issues.append('nonpositive_nfunc')
    if header.unused_word != 0:
        issues.append('unused_word_nonzero_for_go126_profile')
    offsets = header.table_offsets
    previous = HEADER_SIZE
    for name, offset in offsets:
        if offset < HEADER_SIZE:
            issues.append(f'offset_inside_header:{name}')
        if offset < previous:
            issues.append(f'offset_order:{name}')
        if address + offset >= ADDRESS_LIMIT:
            issues.append(f'address_overflow:{name}')
        previous = offset
    # At least one byte per filename, including NUL. This is a lower bound;
    # we do not recover filenames or assume that the checked span excludes padding.
    if header.nfiles > max(0, header.pctab_offset - header.filetab_offset):
        issues.append('nfiles_exceeds_filetab_span')
    # Go 1.26: nfunc pairs of uint32s, followed by only the final uint32 end PC.
    ftab_size = header.nfunc * 8 + 4
    if ftab_size <= 0 or address + header.pcln_offset + ftab_size > ADDRESS_LIMIT:
        issues.append('ftab_range_overflow')
    if issues:
        return HeaderCandidate(address, 'invalid', False, header, (), tuple(issues), result)

    tables = []
    for i, (name, offset) in enumerate(offsets):
        size = offsets[i+1][1] - offset if i < 4 else ftab_size
        start = address + offset
        mapped = memory.is_mapped(start, size)
        captured = memory.is_captured(start, size)
        captured_bytes = sum(max(0, min(start+size, r.end) - max(start, r.start))
                             for r in memory.captured_ranges)
        tables.append(TableReference(name, offset, start, size,
                                     'to_next_table' if i < 4 else 'ftab_minimum',
                                     mapped, captured, captured_bytes))
        if not mapped:
            issues.append(f'unmapped_reference:{name}')
    return HeaderCandidate(address, 'invalid' if issues else 'valid', True, header,
                           tuple(tables), tuple(issues), result)
