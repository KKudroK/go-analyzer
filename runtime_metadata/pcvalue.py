"""Bounded Go 1.26 runtime/symtab.go step decoding, independent of PC relocation."""
from dataclasses import asdict, dataclass

from .reader import DecodeError, require


@dataclass(frozen=True)
class PCValueRange:
    start: int
    end: int
    value: int
    data_start: int
    data_end: int


@dataclass(frozen=True)
class PCValueStream:
    offset: int
    address: int
    status: str
    intervals: tuple[PCValueRange, ...]
    bytes_consumed: int
    terminated: bool
    issues: tuple[dict, ...]

    def to_dict(self):
        return asdict(self)


def decode_pcvalue(reader, *, pctab_bounds, offset, pc_quantum, max_steps=65536,
                   max_stream_bytes=1024*1024):
    """Decode relative half-open PC ranges; an absent table performs no read.

    The runtime distinguishes a literal 0 delta byte (after the first row) from
    a nonminimal varint encoding of zero. Value arithmetic is signed int32.
    Missing evidence retains completed rows. Reading never crosses pctab bounds.
    """
    for name, value in [('pc_quantum',pc_quantum),('max_steps',max_steps),('max_stream_bytes',max_stream_bytes)]:
        if type(value) is not int or value <= 0:
            raise ValueError(f'{name} must be positive')
    start = pctab_bounds[0]+offset
    if offset == 0:
        return PCValueStream(offset,start,'absent',(),0,False,())
    cursor, pc, value = start, 0, -1
    intervals = []

    def byte():
        nonlocal cursor
        require(cursor-start < max_stream_bytes, 'pc_stream_byte_limit', status='partial', address=cursor)
        result = reader.integer(cursor, 1, pctab_bounds)
        cursor += 1
        return result

    def varint(first):
        result = first & 127
        if first < 128:
            return result
        for i in range(1,5):
            b = byte()
            require(i < 4 or b <= 15, 'pc_varint_overflow', address=cursor-1)
            result |= (b & 127) << (7*i)
            if b < 128:
                return result
        raise DecodeError('pc_varint_overflow',address=cursor-1)

    try:
        require(0 < offset < pctab_bounds[1]-pctab_bounds[0], 'invalid_pc_stream_offset', address=start)
        while True:
            row_start = cursor
            first = byte()
            if first == 0 and intervals:
                return PCValueStream(offset,start,'valid',tuple(intervals),cursor-start,True,())
            require(len(intervals) < max_steps, 'pc_step_limit', status='partial', address=row_start)
            unsigned_delta = varint(first)
            delta = -(unsigned_delta & 1) ^ (unsigned_delta >> 1)
            value = ((value+delta+(1 << 31)) % (1 << 32))-(1 << 31)
            pc_delta = varint(byte()) * pc_quantum
            require(pc_delta > 0, 'pc_does_not_advance', address=row_start)
            require(pc+pc_delta < 1 << 64, 'pc_offset_overflow', address=row_start)
            intervals.append(PCValueRange(pc,pc+pc_delta,value,row_start,cursor))
            pc += pc_delta
    except DecodeError as exc:
        return PCValueStream(offset,start,exc.issue['status'],tuple(intervals),cursor-start,False,(exc.issue,))
