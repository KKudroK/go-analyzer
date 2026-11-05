"""Process virtual-memory API, independent of Go parsers and kernel discovery."""
from bisect import bisect_right

from .elf import ADDRESS_LIMIT, CoreFile
from .errors import MemoryReadError
from .manifest import load_manifest
from .models import MemoryFragment, MemoryGap, ReadResult


class ProcessMemory:
    @classmethod
    def open(cls, core, manifest, *, max_read_size=16 * 1024 * 1024):
        return cls(core, manifest, max_read_size=max_read_size)

    def __init__(self, core, manifest, *, max_read_size=16 * 1024 * 1024):
        if type(max_read_size) is not int or not 0 < max_read_size <= 256 * 1024 * 1024:
            raise ValueError('max_read_size must be 1..268435456 bytes')
        self.max_read_size = max_read_size
        self._core = CoreFile(core)
        try:
            metadata = load_manifest(manifest, self._core)
        except BaseException:
            self._core.close()
            raise
        self.pid = metadata.pid
        self.starttime = metadata.starttime
        self.process_status = metadata.process_status
        self.capture_complete = metadata.capture_complete
        self.warnings = metadata.warnings
        self.architecture = self._core.architecture
        self.mappings = metadata.mappings
        self.captured_ranges = self._core.loads
        self.threads = self._core.threads
        self.file_mappings = self._core.file_mappings
        self.notes = self._core.notes
        self._read_errors = metadata.read_errors
        self._mapping_starts = tuple(m.start for m in self.mappings)
        self._load_starts = tuple(r.start for r in self.captured_ranges)
        self._error_starts = tuple(g.start for g in self._read_errors)

    def __enter__(self):
        self._check_open()
        return self

    def __exit__(self, *args):
        self.close()

    def close(self):
        self._core.close()

    def _check_open(self):
        if self._core.fd is None:
            raise ValueError('process memory is closed')

    @staticmethod
    def _check_range(address, size):
        if (type(address) is not int or type(size) is not int
                or not 0 <= address < ADDRESS_LIMIT or size < 0
                or address + size > ADDRESS_LIMIT):
            raise ValueError('request must be a nonnegative range in the 64-bit address space')

    def find_mapping(self, address):
        self._check_range(address, 1)
        index = bisect_right(self._mapping_starts, address) - 1
        if index >= 0 and address < self.mappings[index].end:
            return self.mappings[index]
        return None

    @staticmethod
    def _covered(address, size, ranges, starts):
        end = address + size
        while address < end:
            index = bisect_right(starts, address) - 1
            if index < 0 or address >= ranges[index].end:
                return False
            address = min(end, ranges[index].end)
        return True

    def is_mapped(self, address, size=1):
        self._check_range(address, size)
        return self._covered(address, size, self.mappings, self._mapping_starts)

    def is_captured(self, address, size=1):
        """Coverage at open time; subsequent I/O failures are reported by read()."""
        self._check_range(address, size)
        return self._covered(address, size, self.captured_ranges, self._load_starts)

    def read(self, address, size):
        """Read every requested byte or raise MemoryReadError. Never pad."""
        result = self.read_partial(address, size)
        if not result.complete:
            raise MemoryReadError(result)
        return b''.join(fragment.data for fragment in result.fragments)

    def read_partial(self, address, size):
        """Return positioned fragments and gaps; do not concatenate across holes."""
        self._check_open()
        self._check_range(address, size)
        if size > self.max_read_size:
            raise ValueError(f'request exceeds max_read_size ({self.max_read_size} bytes)')
        cursor, end = address, address + size
        fragments, gaps = [], []
        while cursor < end:
            index = bisect_right(self._load_starts, cursor) - 1
            if index >= 0 and cursor < self.captured_ranges[index].end:
                region = self.captured_ranges[index]
                stop = min(end, region.end)
                file_offset = region.file_offset + cursor - region.start
                try:
                    data = self._core.pread(file_offset, stop - cursor)
                except OSError as exc:
                    gaps.append(MemoryGap(cursor, stop, 'io_error', exc.errno))
                else:
                    if data:
                        fragments.append(MemoryFragment(cursor, data, file_offset))
                    if len(data) != stop - cursor:
                        gaps.append(MemoryGap(cursor + len(data), stop, 'core_truncated'))
                cursor = stop
            else:
                next_load = self._load_starts[index + 1] if index + 1 < len(self._load_starts) else end
                stop = min(end, next_load)
                gaps.extend(self._explain_missing(cursor, stop))
                cursor = stop
        return ReadResult(address, size, tuple(fragments), tuple(gaps))

    def _explain_missing(self, cursor, end):
        while cursor < end:
            index = bisect_right(self._mapping_starts, cursor) - 1
            if index < 0 or cursor >= self.mappings[index].end:
                next_mapping = self._mapping_starts[index + 1] if index + 1 < len(self.mappings) else end
                stop = min(end, next_mapping)
                yield MemoryGap(cursor, stop, 'unmapped')
            else:
                mapping = self.mappings[index]
                stop = min(end, mapping.end)
                if not mapping.selected:
                    yield MemoryGap(cursor, stop, f'excluded:{mapping.reason}')
                else:
                    error_index = bisect_right(self._error_starts, cursor) - 1
                    if error_index >= 0 and cursor < self._read_errors[error_index].end:
                        error = self._read_errors[error_index]
                        stop = min(stop, error.end)
                        yield MemoryGap(cursor, stop, error.reason, error.errno)
                    else:
                        if error_index + 1 < len(self._read_errors):
                            stop = min(stop, self._read_errors[error_index + 1].start)
                        yield MemoryGap(cursor, stop, 'not_captured')
            cursor = stop

    def summary(self):
        return {
            'core': str(self._core.path), 'architecture': self.architecture,
            'pid': self.pid, 'starttime': self.starttime,
            'identity_validation': 'manifest filename/starttime + ELF PID/TIDs; no independent ELF starttime',
            'process_status': self.process_status, 'capture_complete': self.capture_complete,
            'mapping_count': len(self.mappings),
            'selected_mapping_count': sum(m.selected for m in self.mappings),
            'captured_range_count': len(self.captured_ranges),
            'captured_bytes': sum(r.end - r.start for r in self.captured_ranges),
            'threads': [dict(tid=t.tid, registers=dict(t.registers),
                             fp_bytes=len(t.fp_registers or b''), xstate_bytes=len(t.xstate or b''))
                        for t in self.threads],
            'file_mappings': [dict(start=m.start, end=m.end, file_offset=m.file_offset,
                                   path=m.path, path_bytes_hex=m.path_bytes.hex()) for m in self.file_mappings],
            'warnings': list(self.warnings),
        }
