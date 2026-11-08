"""Exact reads, range checks and budgets shared by static metadata decoders."""
from dataclasses import asdict

LIMIT = 1 << 64


class DecodeError(Exception):
    def __init__(self, code, *, status='invalid', address=None, size=None, gaps=()):
        super().__init__(code)
        self.issue = dict(code=code, status=status, address=address, size=size,
                          gaps=[asdict(g) for g in gaps])


def require(condition, code, **kwargs):
    if not condition:
        raise DecodeError(code, **kwargs)


def add_issue(record, error):
    record['issues'].append(error.issue)
    record['status'] = 'invalid' if any(i['status'] == 'invalid' for i in record['issues']) else 'partial'


class Reader:
    def __init__(self, memory, limits):
        self.memory, self.limits, self.used = memory, limits, 0

    def read(self, address, size, bounds=None):
        require(0 <= address < LIMIT and size >= 0 and address+size <= LIMIT,
                'address_overflow', address=address, size=size)
        if bounds is not None:
            require(bounds[0] <= address and address+size <= bounds[1],
                    'outside_metadata_range', address=address, size=size)
        require(size <= self.limits.max_read_bytes-self.used, 'read_budget',
                status='partial', address=address, size=size)
        self.used += size
        data = bytearray()
        cursor = address
        while cursor < address+size:
            count = min(address+size-cursor, self.memory.max_read_size)
            result = self.memory.read_partial(cursor, count)
            if not result.complete:
                raise DecodeError('missing_bytes', status='partial', address=cursor,
                                  size=count, gaps=result.gaps)
            data.extend(b''.join(f.data for f in result.fragments))
            cursor += count
        return bytes(data)

    def integer(self, address, size, bounds=None, signed=False):
        return int.from_bytes(self.read(address, size, bounds), 'little', signed=signed)

    def cstring(self, address, bounds):
        raw = bytearray()
        while address+len(raw) < bounds[1]:
            require(len(raw) < self.limits.max_name_bytes, 'name_limit', status='partial', address=address)
            byte = self.read(address+len(raw), 1, bounds)
            if byte == b'\0':
                return decode_text(bytes(raw))
            raw.extend(byte)
        raise DecodeError('unterminated_name', address=address)


def decode_text(raw):
    try:
        return raw.decode('utf-8')
    except UnicodeDecodeError:
        raise DecodeError('invalid_utf8') from None


def slice_bounds(module, name):
    value = module.slice(name)
    require(value.complete, 'missing_'+name, status='partial')
    require(0 <= value.length <= value.capacity, 'invalid_'+name)
    return value.data, value.data + value.length*value.element_size
