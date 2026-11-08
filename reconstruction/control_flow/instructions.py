"""Detail adapter over the existing captured, entry-anchored linear prefix."""
from reconstruction.code_recovery.disassemble import CapstoneDecoder
from .models import GraphLimitExceeded, InstructionSet, StructuredInstruction


class DetailDecoder(CapstoneDecoder):
    def __init__(self):
        super().__init__()
        self.engine.detail = True
        import capstone as cs
        from capstone import x86_const as x
        self.cs, self.x = cs, x
        self.unsupported = {getattr(x, 'X86_INS_' + n) for n in (
            'LCALL', 'LJMP', 'RETF', 'RETFQ', 'IRET', 'IRETD', 'IRETQ',
            'SYSCALL', 'SYSRET', 'SYSENTER', 'SYSEXIT', 'INT', 'INT1', 'INTO',
            'RSM', 'VMCALL', 'VMLAUNCH', 'VMRESUME', 'VMMCALL', 'VMRUN',
            'XBEGIN', 'XABORT', 'XEND') if hasattr(x, 'X86_INS_' + n)}
        self.traps = {getattr(x, 'X86_INS_' + n) for n in ('INT3', 'UD0', 'UD1', 'UD2', 'HLT')
                      if hasattr(x, 'X86_INS_' + n)}
        self.loops = {x.X86_INS_LOOP, x.X86_INS_LOOPE, x.X86_INS_LOOPNE}

    def decode(self, raw, address):
        # count=0 is unlimited in Capstone: always request exactly one instruction.
        return next(self.engine.disasm(raw, address, count=1), None)

    def describe(self, insn, row):
        cs, x = self.cs, self.x
        groups = set(insn.groups)
        kind, reason = 'sequential', None
        if insn.id in self.unsupported:
            kind, reason = 'unsupported', 'unsupported_control_transfer'
        elif insn.id in self.traps:
            kind = 'trap'
        elif insn.id == x.X86_INS_CALL:
            kind = 'call'
        elif insn.id == x.X86_INS_JMP:
            kind = 'jump'
        elif cs.CS_GRP_JUMP in groups or insn.id in self.loops:
            kind = 'conditional'
        elif insn.id == x.X86_INS_RET:
            kind = 'return'
        elif groups.intersection({cs.CS_GRP_CALL, cs.CS_GRP_RET, cs.CS_GRP_IRET,
                                  cs.CS_GRP_INT, cs.CS_GRP_BRANCH_RELATIVE}):
            kind, reason = 'unsupported', 'unsupported_control_transfer'
        operands = []
        for op in insn.operands:
            item = dict(size=op.size, access_bits=op.access,
                        access_status='backend_reported' if op.access else 'unspecified',
                        read=bool(op.access & cs.CS_AC_READ), write=bool(op.access & cs.CS_AC_WRITE))
            if op.type == x.X86_OP_REG:
                item.update(kind='register', register=insn.reg_name(op.reg), register_id=op.reg)
            elif op.type == x.X86_OP_IMM:
                item.update(kind='immediate', immediate=op.imm)
            elif op.type == x.X86_OP_MEM:
                m = op.mem
                item.update(kind='memory', role='address_expression' if insn.id == x.X86_INS_LEA else 'memory_operand',
                            memory=dict(segment=insn.reg_name(m.segment), base=insn.reg_name(m.base),
                                        index=insn.reg_name(m.index), scale=m.scale, displacement=m.disp))
            else:
                item.update(kind='unknown', operand_type=op.type)
            operands.append(item)
        target = None
        if kind in ('call', 'jump', 'conditional') and operands and operands[0]['kind'] == 'immediate':
            value = operands[0]['immediate']
            # Capstone exposes x86 operands as signed int64. Preserve the raw signed
            # immediate, and use its 64-bit address representation for a branch.
            if -(1 << 63) <= value < (1 << 64):
                target = value & ((1 << 64) - 1)
        status = 'backend_reported'
        try:
            reads, writes = insn.regs_access()
            reads, writes = [insn.reg_name(r) for r in reads], [insn.reg_name(r) for r in writes]
        except cs.CsError:
            reads, writes, status = None, None, 'unavailable'
        return StructuredInstruction(insn.address, insn.size, bytes(insn.bytes).hex(), insn.mnemonic,
            insn.op_str, insn.id, [insn.group_name(g) for g in sorted(groups)], operands,
            reads, writes, dict(eflags=insn.eflags, fpu_flags=insn.fpu_flags,
                                interpretation='backend_union_flags'), kind, target,
            row['provenance'], row.get('annotation_index'), status, reason)


def structure_instructions(function_code, *, decoder, budget):
    result = InstructionSet()
    code = function_code.code
    if code.anchor_status == 'rejected':
        result.issues.append('anchor_rejected')
        return result
    cursor = code.function.get('entry_pc')
    # Only the contiguous captured prefix can provide instruction bytes.
    parts, stop = [], cursor
    for f in code.fragments:
        if f.address != stop:
            break
        parts.append(f.data)
        stop += len(f.data)
    captured = b''.join(parts)
    entry = cursor
    try:
        for row in function_code.decoded.instructions:
            budget.take('detail_instructions')
            raw = bytes.fromhex(row['bytes_hex'])
            if (row['address'] != cursor or not 1 <= row['size'] <= 15 or len(raw) != row['size']
                    or cursor + len(raw) > stop
                    or captured[cursor-entry:cursor-entry+len(raw)] != raw):
                result.issues.append('linear_record_disagreement')
                break
            insn = decoder.decode(raw, cursor)
            if insn is None or insn.address != cursor or insn.size != row['size'] or bytes(insn.bytes) != raw:
                result.issues.append('detail_decoder_disagreement')
                break
            result.instructions.append(decoder.describe(insn, row))
            cursor += insn.size
    except (GraphLimitExceeded, ValueError) as exc:
        result.issues.append(str(exc))
    result.complete = (not result.issues and function_code.decoded.decode_complete
                       and len(result.instructions) == len(function_code.decoded.instructions))
    if not function_code.decoded.decode_complete:
        result.issues.append(function_code.decoded.reason or 'linear_decode_incomplete')
    return result
