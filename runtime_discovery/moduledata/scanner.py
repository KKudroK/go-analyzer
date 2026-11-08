"""Linear aligned-pointer search over captured readable/writable ranges."""
import struct

from memory_input import MemoryGap
from runtime_discovery.pcheader import parse_pcheader, scan_pcheaders
from .layout import address_option, validate_options
from .models import ModuleScan
from .parser import parse_moduledata


def scan_moduledata(memory, *, pcheader_addresses=None, chunk_size=1024*1024,
                    max_candidates=4096, max_pcheader_candidates=4096, max_text_sections=4096):
    validate_options(memory, max_text_sections)
    for name, value, minimum in [('chunk_size',chunk_size,8), ('max_candidates',max_candidates,1),
                                  ('max_pcheader_candidates',max_pcheader_candidates,1)]:
        if type(value) is not int or value < minimum:
            raise ValueError(f'{name} must be at least {minimum}')
    chunk_size = min(chunk_size, memory.max_read_size)
    gaps, headers = [], []
    header_complete = True
    if pcheader_addresses is None:
        header_scope = 'automatic_captured_ranges'
        search = scan_pcheaders(memory, chunk_size=chunk_size, max_candidates=max_pcheader_candidates)
        headers = list(search.candidates)
        header_complete = search.scan_complete
        gaps.extend(search.read_gaps)
    else:
        header_scope = 'specified_addresses'
        seen = set()
        for address in pcheader_addresses:
            address_option(address, 'pcHeader address')
            if address in seen:
                continue
            if len(seen) == max_pcheader_candidates:
                header_complete = False
                break
            seen.add(address)
            headers.append(parse_pcheader(memory, address))
    anchors = {h.address for h in headers if h.status == 'valid'}
    candidates, bytes_read = [], 0

    def finish(reason=None):
        if reason is None:
            reason = 'pc_header_scan_incomplete' if not header_complete else ('scan_read_error' if gaps else None)
        return ModuleScan(tuple(candidates), tuple(headers), reason is None,
                          memory.capture_complete, bytes_read, tuple(gaps), reason,
                          header_scope, header_complete)

    if not anchors:
        return finish()
    tail, tail_end = b'', None
    for region in memory.captured_ranges:
        if region.flags & 6 != 6:
            continue
        cursor = region.start
        while cursor < region.end:
            size = min(chunk_size, region.end-cursor)
            result = memory.read_partial(cursor, size)
            bytes_read += sum(len(f.data) for f in result.fragments)
            for gap in result.gaps:
                if gaps and gaps[-1].end == gap.start and (gaps[-1].reason,gaps[-1].errno) == (gap.reason,gap.errno):
                    previous = gaps[-1]
                    gaps[-1] = MemoryGap(previous.start,gap.end,gap.reason,gap.errno)
                else:
                    gaps.append(gap)
            for fragment in result.fragments:
                if tail_end != fragment.address:
                    tail = b''
                data = tail+fragment.data
                base = fragment.address-len(tail)
                begin = (-base) % 8
                end = begin+max(0, (len(data)-begin)//8)*8
                for i, (pointer,) in enumerate(struct.iter_unpack('<Q', memoryview(data)[begin:end])):
                    if pointer in anchors:
                        address = base+begin+i*8
                        candidates.append(parse_moduledata(memory, address, pcheader_address=pointer,
                                                           max_text_sections=max_text_sections))
                        if len(candidates) >= max_candidates:
                            return finish('candidate_limit')
                tail, tail_end = data[-7:], fragment.address+len(fragment.data)
            cursor += size
    return finish()
