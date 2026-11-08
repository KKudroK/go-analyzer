"""Bounded Go global GC programs (runtime/mbitmap.go runGCProg)."""
def decode_gc_program(read, address, *, max_bits, work):
    bits=[];cursor=address
    def byte():
        nonlocal cursor
        work.take('root_program_bytes')
        raw=read(cursor,1);cursor+=1
        if len(raw)!=1:raise ValueError('gc_program_missing_byte')
        return raw[0]
    def varint():
        value=0
        for shift in range(0,64,7):
            b=byte();value|=(b&127)<<shift
            if value>=1<<64:raise ValueError('gc_program_varint_overflow')
            if not b&128:return value
        raise ValueError('gc_program_varint_overflow')
    while True:
        op=byte()
        if not op:return bits
        count=op&127
        if op&128:
            count=count or varint();repeats=varint()
            if not count or count>len(bits):raise ValueError('gc_program_invalid_repeat')
            amount=count*repeats
            if len(bits)+amount>max_bits:raise ValueError('gc_program_output_outside_region')
            work.take('root_words',amount);bits.extend(bits[-count:]*repeats)
        else:
            if len(bits)+count>max_bits:raise ValueError('gc_program_output_outside_region')
            work.take('root_words',count)
            raw=bytes(byte() for _ in range((count+7)//8))
            bits.extend((raw[i//8]>>(i%8))&1 for i in range(count))
