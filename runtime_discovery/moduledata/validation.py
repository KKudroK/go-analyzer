"""Bounded Go 1.26 reference checks; no deep function/type/itab reconstruction."""
import struct

from runtime_discovery.pcheader.models import TableReference
from .layout import LIMIT
from .models import Check, FtabEndpoints, TextSection


class LinkValidator:
    def __init__(self, memory, module):
        self.memory, self.module = memory, module
        self.checks, self.references, self.gaps, self.sections = [], [], [], []
        self.endpoints = FtabEndpoints()
        self.good_slices = set()

    def check(self, name, passed, detail):
        self.checks.append(Check(name, 'unavailable' if passed is None else ('pass' if passed else 'fail'), detail))
        return passed

    def covered(self, address, size, flags=0):
        if not 0 <= address < LIMIT or size < 0 or address+size > LIMIT:
            return False
        end = address+size
        while address < end:
            mapping = self.memory.find_mapping(address)
            if mapping is None or mapping.flags & flags != flags:
                return False
            address = min(end, mapping.end)
        return True

    def reference(self, name, address, size, basis):
        mapped = self.memory.is_mapped(address, size)
        count = sum(max(0, min(address+size, r.end)-max(address, r.start))
                    for r in self.memory.captured_ranges)
        self.references.append(TableReference(name, 0, address, size, basis, mapped,
                                              self.memory.is_captured(address, size), count))
        return mapped

    def read(self, name, address, size):
        # Callers validate sizes before this method. Chunk reads obey ProcessMemory limits.
        cursor, data, complete = address, bytearray(), True
        while cursor < address+size:
            amount = min(self.memory.max_read_size, address+size-cursor)
            result = self.memory.read_partial(cursor, amount)
            self.gaps.extend(result.gaps)
            if result.complete:
                data.extend(b''.join(f.data for f in result.fragments))
            else:
                complete = False
            cursor += amount
        self.check(name, True if complete else None, 'required reference bytes are collected')
        return bytes(data) if complete else None

    def validate(self, header, max_sections):
        for value in self.module.slices:
            if not value.complete:
                self.check('slice:'+value.name, None, 'slice descriptor has missing words')
                continue
            ptr, length, cap, width = value.data, value.length, value.capacity, value.element_size
            good = (0 <= length <= cap and ptr+cap*width <= LIMIT
                    and (cap == 0 or ptr != 0 and ptr % value.alignment == 0))
            if not self.check('slice:'+value.name, good, 'length/capacity, pointer alignment and bounds'):
                continue
            if self.check('slice_mapping:'+value.name, self.reference(value.name, ptr, length*width, 'slice_length'),
                          'live slice extent is mapped'):
                self.good_slices.add(value.name)
        h = header.header if header and header.status == 'valid' else None
        if h:
            for index, (name, offset) in enumerate(h.table_offsets):
                s = self.module.slice(name)
                self.check('table_address:'+name, None if s.data is None else s.data == h.address+offset,
                           'moduledata slice matches pcHeader-relative address')
                if name in self.good_slices and index < 4:
                    next_start = h.address+h.table_offsets[index+1][1]
                    self.check('table_extent:'+name, s.data+s.length*s.element_size <= next_start,
                               'live table does not overlap the next table')
            ftab, pcln = self.module.slice('ftab'), self.module.slice('pclntable')
            self.check('ftab_address', None if ftab.data is None or pcln.data is None else ftab.data == pcln.data,
                       'ftab begins at pclntable, without an extra eight bytes')
            self.check('ftab_count', None if ftab.length is None else ftab.length == h.nfunc+1,
                       'nfunc functions plus the terminal PC entry')
            self.check('pclntable_minimum', None if pcln.length is None else pcln.length >= h.nfunc*8+4,
                       'pclntable contains the complete entryoff/funcoff table and terminal entryoff')
        self.boundaries()
        code_ready = self.text_sections(max_sections)
        if h:
            self.ftab_endpoints(h, code_ready)

    def boundaries(self):
        m = self.module
        minimum, maximum = m.scalar('minpc'), m.scalar('maxpc')
        self.check('pc_bounds', None if minimum is None or maximum is None else 0 < minimum < maximum,
                   'nonempty ordered module PC interval')
        for first, last in [('noptrdata','enoptrdata'), ('data','edata'), ('bss','ebss'),
                            ('noptrbss','enoptrbss'), ('covctrs','ecovctrs'), ('types','etypes')]:
            lo, hi = m.scalar(first), m.scalar(last)
            if lo is None or hi is None:
                self.check('range:'+first, None, 'boundary words are missing')
                continue
            if self.check('range_order:'+first, lo <= hi and (first != 'types' or lo < hi), 'ordered boundaries'):
                self.check('range:'+first, self.reference(first,lo,hi-lo,'boundary_pair'), 'region is mapped')
        for name in ('findfunctab','rodata','gofunc'):
            ptr = m.scalar(name)
            self.check('pointer:'+name, None if ptr is None else ptr != 0 and self.covered(ptr,1),
                       'nonnull mapped metadata reference point')
        pcln = m.slice('pclntable')
        end, gofunc, hdr = m.scalar('epclntab'), m.scalar('gofunc'), m.scalar('pc_header')
        if None in (pcln.data, pcln.length, end, gofunc, hdr):
            self.check('metadata_bounds', None, 'metadata boundary words are missing')
        else:
            ordered = hdr < end and pcln.length >= 0 and pcln.data+pcln.length <= gofunc <= end
            if self.check('metadata_bounds', ordered, 'pclntable end <= gofunc <= epclntab, with nonempty header range'):
                self.check('funcdata_mapping', self.reference('funcdata', gofunc, end-gofunc, 'gofunc_to_epclntab'),
                           'auxiliary function metadata range is mapped')

    def text_sections(self, max_sections):
        m = self.module
        text, etext = m.scalar('text'), m.scalar('etext')
        if text is None or etext is None:
            self.check('text_bounds', None, 'text boundary words are missing')
            return False
        if not self.check('text_bounds', 0 < text < etext, 'nonempty ordered code range'):
            return False
        s = m.slice('textsectmap')
        if 'textsectmap' not in self.good_slices:
            return False
        if s.length <= 1:
            return bool(self.check('text_mapping', self.covered(text, etext-text, 1), 'code range is executable'))
        if s.length > max_sections:
            self.check('textsectmap_limit', None, 'text section count exceeds the validation budget')
            return False
        raw = self.read('textsectmap_bytes', s.data, s.length*24)
        if raw is None:
            return False
        self.sections = [TextSection(*words) for words in struct.iter_unpack('<QQQ', raw)]
        previous, good = 0, True
        for i, sect in enumerate(self.sections):
            end = sect.baseaddr+sect.end-sect.vaddr
            ok = (previous <= sect.vaddr < sect.end and text <= sect.baseaddr < end <= etext
                  and end <= LIMIT and self.covered(sect.baseaddr, end-sect.baseaddr, 1))
            self.check('text_section:'+str(i), ok, 'ordered logical interval and executable relocated extent')
            previous = sect.end
            good = good and ok
        return good

    def text_addr(self, off):
        if not self.sections:
            value = self.module.scalar('text')+off
        else:
            value = None
            for i, sect in enumerate(self.sections):
                if sect.vaddr <= off < sect.end or i == len(self.sections)-1 and off == sect.end:
                    value = sect.baseaddr+off-sect.vaddr
                    break
        if value is None or not self.module.scalar('text') <= value <= self.module.scalar('etext') or value >= LIMIT:
            return None
        return value

    def ftab_endpoints(self, h, code_ready):
        ftab, pcln = self.module.slice('ftab'), self.module.slice('pclntable')
        if not {'ftab','pclntable'}.issubset(self.good_slices):
            return
        if ftab.length != h.nfunc+1 or ftab.data != pcln.data or pcln.length < h.nfunc*8+4:
            return
        first = self.read('ftab_first_bytes', ftab.data, 8)
        last = self.read('ftab_terminal_bytes', ftab.data+h.nfunc*8, 4)
        entry, funcoff = struct.unpack('<II', first) if first is not None else (None, None)
        end = struct.unpack('<I', last)[0] if last is not None else None
        if funcoff is not None:
            self.check('first_funcoff', h.nfunc*8+4 <= funcoff and funcoff+4 <= pcln.length and funcoff % 4 == 0,
                       'first _func reference is inside pclntable after ftab')
        if entry is not None and end is not None:
            self.check('ftab_endpoint_order', entry < end, 'first function offset precedes terminal offset')
        first_pc = self.text_addr(entry) if code_ready and entry is not None else None
        end_pc = self.text_addr(end) if code_ready and end is not None else None
        self.endpoints = FtabEndpoints(entry, funcoff, end, first_pc, end_pc)
        for label, pc, offset in [('minpc', first_pc, entry), ('maxpc', end_pc, end)]:
            actual = self.module.scalar(label)
            passed = None if not code_ready or offset is None or actual is None else pc is not None and pc == actual
            self.check('ftab_'+label, passed, 'translated ftab endpoint matches moduledata '+label)
