"""Go 1.26.0 Linux amd64 prefix; NOT a whole-moduledata or version detector.

Source: https://github.com/golang/go/blob/go1.26.0/src/runtime/symtab.go
Writer: https://github.com/golang/go/blob/go1.26.0/src/cmd/link/internal/ld/symtab.go
sys.NotInHeap has zero size. The first excluded field is ptab at 0x198.
"""
PROFILE = 'go1.26-linux-amd64'
PREFIX_SIZE = 0x198
LIMIT = 1 << 64

SCALARS = (
    ('pc_header', 0), ('findfunctab', 0x98), ('minpc', 0xa0), ('maxpc', 0xa8),
    ('text', 0xb0), ('etext', 0xb8), ('noptrdata', 0xc0), ('enoptrdata', 0xc8),
    ('data', 0xd0), ('edata', 0xd8), ('bss', 0xe0), ('ebss', 0xe8),
    ('noptrbss', 0xf0), ('enoptrbss', 0xf8), ('covctrs', 0x100), ('ecovctrs', 0x108),
    ('end', 0x110), ('gcdata', 0x118), ('gcbss', 0x120), ('types', 0x128),
    ('etypes', 0x130), ('rodata', 0x138), ('gofunc', 0x140), ('epclntab', 0x148),
)
# name, prefix offset, element size, element alignment
SLICES = (
    ('funcnametab', 8, 1, 1), ('cutab', 32, 4, 4), ('filetab', 56, 1, 1),
    ('pctab', 80, 1, 1), ('pclntable', 104, 1, 1), ('ftab', 128, 8, 4),
    ('textsectmap', 0x150, 24, 8), ('typelinks', 0x168, 4, 4),
    ('itablinks', 0x180, 8, 8),
)


def validate_options(memory, max_text_sections):
    if memory.architecture != 'x86_64':
        raise ValueError('moduledata profile supports Linux x86-64 only')
    if memory.max_read_size < PREFIX_SIZE:
        raise ValueError('memory max_read_size must accommodate the 408-byte moduledata prefix')
    if type(max_text_sections) is not int or not 1 <= max_text_sections <= 65536:
        raise ValueError('max_text_sections must be 1..65536')


def address_option(value, name):
    if type(value) is not int or not 0 <= value < LIMIT:
        raise ValueError(f'{name} must be inside the 64-bit address space')
