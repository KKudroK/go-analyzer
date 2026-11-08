"""A typed func slot points to a funcval; only its code word is decoded."""
from shared.runtime_state import BudgetExceeded
from .models import ValueRecord,ObjectLimit
from .values import read_value,fail,DecodeStop

def decode_function_value(memory,view,*,types,allocations,profile,budget,work,record=None):
    record=record or ValueRecord(view,kind='func')
    try:
        def read(a,n):return read_value(memory,record,a,n,allocations=allocations,budget=budget,work=work)
        pointer=int.from_bytes(read(view.address,8),'little')
        record.value=dict(funcval_address=pointer,code_address=None,nil=pointer==0,closure_environment='uninterpreted')
        if pointer:
            if pointer%8:fail(record,'unaligned_funcval','invalid')
            code=int.from_bytes(read(pointer,8),'little');record.value['code_address']=code
            mapping=memory.find_mapping(code)
            if mapping is None or not mapping.executable:fail(record,'funcval_code_unmapped')
    except DecodeStop:pass
    except (BudgetExceeded,ObjectLimit) as exc:record.issue(str(exc))
    except ValueError as exc:record.issue('invalid_funcval_range','invalid',message=str(exc))
    return record
