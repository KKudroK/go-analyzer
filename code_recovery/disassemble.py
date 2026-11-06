"""Entry-anchored linear disassembly; never skip a hole or guess a restart."""
from bisect import bisect_right
from importlib.metadata import version as distribution_version
from .models import DecodedCode


class DecoderUnavailable(RuntimeError):
    pass


class CapstoneDecoder:
    def __init__(self):
        try:
            import capstone as cs
        except (ImportError, OSError) as exc:
            raise DecoderUnavailable("Code recovery requires the optional extra: pip install '.[code]'") from exc
        try:
            distribution = distribution_version('capstone')
            version = tuple(int(v) for v in distribution.split('.')[:3])
            if not (5, 0, 9) <= version < (6,):
                raise ValueError('requires capstone >=5.0.9,<6')
            self.engine = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
            self.engine.syntax = cs.CS_OPT_SYNTAX_INTEL
            self.engine.detail = False
            self.engine.skipdata = False
            self.version = dict(name='capstone', distribution=distribution, binding=cs.__version__,
                                native=list(cs.cs_version()), architecture='x86_64', syntax='intel')
        except Exception as exc:
            raise DecoderUnavailable(f'Cannot initialize Capstone: {exc}') from exc

    def instructions(self, data, address, count):
        if count <= 0:
            return iter(())
        return self.engine.disasm_lite(data, address, count=count)


def decode_function_bytes(code, *, decoder, budget):
    result = DecodedCode()
    entry = code.function.get('entry_pc')
    cursor = entry
    prefix = []
    if code.anchor_status == 'rejected':
        result.reason = 'anchor_rejected'
    else:
        for fragment in code.fragments:
            if fragment.address != cursor:
                break
            prefix.append(fragment.data)
            cursor += len(fragment.data)
        if not prefix:
            result.reason = 'code_byte_limit' if code.unprocessed else 'missing_entry_bytes'

    prefix_end = cursor
    cursor = entry
    if prefix:
        data = b''.join(prefix)
        count = min(budget.limits.max_instructions_per_function,
                    budget.limits.max_instructions-budget.instructions)
        starts = [f.address for f in code.fragments]
        for address, size, mnemonic, operands in decoder.instructions(data, entry, count):
            if address != cursor or size <= 0 or address+size > prefix_end:
                raise RuntimeError('decoder returned an invalid instruction extent')
            provenance = []
            i = bisect_right(starts, address)-1
            stop = address+size
            while i < len(starts) and starts[i] < stop:
                f = code.fragments[i]
                lo, hi = max(address,f.address), min(stop,f.address+len(f.data))
                provenance.append(dict(fragment_index=i, offset=lo-f.address, size=hi-lo,
                                       file_offset=f.file_offset+lo-f.address))
                i += 1
            result.instructions.append(dict(address=address, size=size,
                bytes_hex=data[address-entry:stop-entry].hex(), mnemonic=mnemonic,
                op_str=operands, provenance=provenance))
            budget.instructions += 1
            result.decoded_bytes += size
            cursor = stop
        if cursor < prefix_end:
            result.reason = 'instruction_limit' if len(result.instructions) == count else 'decode_stopped'
        elif code.gaps:
            result.reason = 'missing_code'
        elif code.unprocessed:
            result.reason = 'code_byte_limit'
        elif result.decoded_bytes < code.captured_bytes:
            result.reason = 'instruction_boundary_unknown'

    for i, fragment in enumerate(code.fragments):
        start = max(cursor if cursor is not None else fragment.address, fragment.address)
        end = fragment.address+len(fragment.data)
        if start < end:
            result.undecoded.append(dict(start=start,end=end,
                bytes_hex=fragment.data[start-fragment.address:].hex(),
                reason=result.reason if start < (prefix_end or 0) else 'instruction_boundary_unknown',
                fragment_index=i, file_offset=fragment.file_offset+start-fragment.address))
    result.decode_complete = (code.extraction_complete and code.anchor_status != 'rejected'
                             and result.decoded_bytes == code.requested_bytes and result.reason is None)
    return result
