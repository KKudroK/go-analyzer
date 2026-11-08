"""Read the selected moduledata prefix without fabricating missing words."""
from runtime_discovery.pcheader import parse_pcheader

from .layout import LIMIT, PREFIX_SIZE, SCALARS, SLICES, address_option, validate_options
from .models import ModuleCandidate, ModuleData, ScalarValue, SliceValue
from .validation import LinkValidator


def _word(result, offset, *, signed=False):
    cursor, stop = result.address + offset, result.address + offset + 8
    data = bytearray()
    for fragment in result.fragments:
        if fragment.address <= cursor < fragment.address + len(fragment.data):
            count = min(stop-cursor, fragment.address+len(fragment.data)-cursor)
            data.extend(fragment.data[cursor-fragment.address:cursor-fragment.address+count])
            cursor += count
            if cursor == stop:
                return int.from_bytes(data, 'little', signed=signed)
    return None


def parse_moduledata(memory, address, *, pcheader_address=None, max_text_sections=4096):
    validate_options(memory, max_text_sections)
    address_option(address, 'moduledata address')
    if pcheader_address is not None:
        address_option(pcheader_address, 'pcHeader address')
    result = memory.read_partial(address, min(PREFIX_SIZE, LIMIT-address))
    module = ModuleData(address,
        tuple(ScalarValue(name, off, _word(result, off)) for name, off in SCALARS),
        tuple(SliceValue(name, off, width, alignment, _word(result, off),
                        _word(result, off+8, signed=True), _word(result, off+16, signed=True))
              for name, off, width, alignment in SLICES))
    validation = LinkValidator(memory, module)
    validation.check('prefix_address', address % 8 == 0 and address+PREFIX_SIZE <= LIMIT,
                     'aligned 408-byte prefix fits the address space')
    full = result.complete and result.size == PREFIX_SIZE
    validation.check('prefix_bytes', True if full else None, 'all selected prefix fields were collected')
    if full:
        validation.check('prefix_mapping', validation.covered(address, PREFIX_SIZE, 6),
                         'moduledata prefix is in readable writable process mappings')
    pointer = module.scalar('pc_header')
    validation.check('pc_header_pointer', None if pointer is None else pointer != 0 and pointer % 8 == 0,
                     'nonnull aligned pcHeader pointer')
    if pcheader_address is not None:
        validation.check('expected_pc_header', None if pointer is None else pointer == pcheader_address,
                         'pcHeader pointer matches the requested anchor')
    header = parse_pcheader(memory, pointer) if pointer and pointer % 8 == 0 else None
    validation.check('pc_header', None if header is None or header.status == 'unavailable'
                     else header.status == 'valid', 'pcHeader fields and reference ranges validate')
    validation.validate(header, max_text_sections)
    if any(c.status == 'fail' for c in validation.checks):
        status = 'invalid'
    elif not any(v.value is not None for v in module.scalars) and not any(
            v.data is not None or v.length is not None or v.capacity is not None for v in module.slices):
        status = 'unavailable'
    elif any(c.status == 'unavailable' for c in validation.checks):
        status = 'partial'
    else:
        status = 'valid'
    gaps = (*result.gaps, *(header.read_result.gaps if header else ()), *validation.gaps)
    return ModuleCandidate(address, status, module, result, header,
                           tuple(validation.references), tuple(validation.checks),
                           validation.endpoints, tuple(validation.sections), tuple(gaps))
