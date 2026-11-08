"""Shared proof used before both liveness and return presentation."""
def return_protocol(function,node):
    if node.data.get('role')!='go_return':return None
    value=function.values.get(node.data.get('return_pc'),{})
    if value.get('kind')!='load' or value.get('width')!=64:return None
    ops=value.get('operands',[])
    if len(ops)!=2:return None
    address=function.values[ops[0]].get('address')
    sp=function.values.get(node.data.get('caller_sp'),{}).get('address')
    if address!=dict(base='entry_sp',offset=0) or sp!=dict(base='entry_sp',offset=8):return None
    # Only the unchanged entry memory is accepted. Stack/return-address writes
    # and frame restoration need a separate verified runtime folding step.
    seen=set();todo=[ops[1]];entry_found=False
    while todo:
        v=todo.pop()
        if v in seen:continue
        seen.add(v);e=function.values[v]
        if e['kind']=='entry_memory':entry_found=True;continue
        if e['kind']=='memory_write' and len(e.get('operands',[]))==3:
            old,address,_=e['operands'];a=function.values[address].get('address');width=(e.get('detail') or {}).get('write_width',0)//8
            if a is None or a['base']!='entry_sp' or width<=0 or not (a['offset']+width<=0 or a['offset']>=8):return None
            todo.append(old);continue
        if e['kind'] not in ('phi','memory_checkpoint') or not e.get('operands'):return None
        todo.extend(set(e['operands']))
    if not entry_found:return None
    if any(value['id'] in v.get('operands',[]) for v in function.values.values()):return None
    return value['id']

