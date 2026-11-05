"""Chunked magic scanning over captured bytes, with explicit incomplete scans."""
from memory_input import MemoryGap, ProcessMemory

from .models import ScanResult
from .parser import MAGIC_BYTES, parse_pcheader, validate_input_profile


def scan_pcheaders(memory: ProcessMemory, *, chunk_size=1024*1024,
                   max_candidates=4096) -> ScanResult:
    """Return all examined candidates; finding one never hides another module.

    Standard magic only. No assertion of non-Go is made for a zero-result scan;
    obfuscated/other-layout metadata is outside this profile.
    """
    validate_input_profile(memory)
    if type(chunk_size) is not int or chunk_size < len(MAGIC_BYTES):
        raise ValueError('chunk_size must be at least 4 bytes')
    if type(max_candidates) is not int or max_candidates <= 0:
        raise ValueError('max_candidates must be positive')
    chunk_size = min(chunk_size, memory.max_read_size)
    candidates, gaps = [], []
    bytes_read = 0
    tail, tail_end = b'', None
    for region in memory.captured_ranges:
        cursor = region.start
        while cursor < region.end:
            size = min(chunk_size, region.end-cursor)
            result = memory.read_partial(cursor, size)
            bytes_read += sum(len(f.data) for f in result.fragments)
            for gap in result.gaps:
                if gaps and gaps[-1].end == gap.start and (gaps[-1].reason, gaps[-1].errno) == (gap.reason, gap.errno):
                    previous = gaps[-1]
                    gaps[-1] = MemoryGap(previous.start, gap.end, gap.reason, gap.errno)
                else:
                    gaps.append(gap)
            for fragment in result.fragments:
                if tail_end != fragment.address:
                    tail = b''
                data = tail + fragment.data
                base = fragment.address-len(tail)
                position = 0
                while True:
                    found = data.find(MAGIC_BYTES, position)
                    if found < 0:
                        break
                    candidates.append(parse_pcheader(memory, base+found))
                    if len(candidates) >= max_candidates:
                        return ScanResult(tuple(candidates), False, memory.capture_complete,
                                          bytes_read, tuple(gaps), 'candidate_limit')
                    position = found+1
                # Only three prior bytes are needed for a four-byte magic. A VA
                # discontinuity (including an unreadable fragment) resets this tail.
                tail = data[-3:]
                tail_end = fragment.address+len(fragment.data)
            cursor += size
    return ScanResult(tuple(candidates), not gaps, memory.capture_complete,
                      bytes_read, tuple(gaps), 'scan_read_error' if gaps else None)
