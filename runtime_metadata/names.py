"""internal/abi.Name: flags, unsigned varint lengths, bytes, optional tag/pkg offset."""
from .reader import DecodeError, require, decode_text


def read_name(reader, address, bounds):
    flags = reader.integer(address, 1, bounds)
    require(flags & ~15 == 0, 'invalid_name_flags', address=address)
    cursor = address+1

    def string_bytes():
        nonlocal cursor
        length = 0
        for shift in range(0, 70, 7):
            byte = reader.integer(cursor, 1, bounds)
            cursor += 1
            require(shift < 63 or byte <= 1, 'name_varint_overflow', address=address)
            length |= (byte & 127) << shift
            if not byte & 128:
                break
        else:
            raise DecodeError('name_varint_overflow', address=address)
        require(length <= reader.limits.max_name_bytes, 'name_limit', status='partial', address=address)
        data = reader.read(cursor, length, bounds)
        cursor += length
        return data

    name = decode_text(string_bytes())
    tag_raw = string_bytes() if flags & 2 else b''
    # Tags are Go string literals and may contain non-UTF-8 bytes. Preserve exact bytes.
    tag = tag_raw.decode('utf-8', errors='backslashreplace')
    pkg_offset = reader.integer(cursor, 4, bounds, signed=True) if flags & 4 else None
    return dict(name=name, flags=flags, exported=bool(flags & 1), embedded=bool(flags & 8),
                tag=tag, tag_bytes_hex=tag_raw.hex(), package_path_offset=pkg_offset)
