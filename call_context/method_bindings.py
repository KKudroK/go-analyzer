"""itab slots carry interface-call receiver words, not an invented concrete signature."""
def bindings_from_interface(record):
    value=record.value or {}
    if record.kind!='interface' or value.get('nil') or not value.get('itab_address'):return []
    if record.status=='invalid':return []
    return [dict(kind='itab_method',code_address=m['code_address'],type_address=m['type_address'],
        context=dict(view_id=record.id,interface_type=record.view.type_address,dynamic_type=value['dynamic_type'],
            itab_address=value['itab_address'],method_index=m['index'],method_name=m.get('name'),
            receiver_storage=value['storage'],receiver_word=value['data_word'],receiver_basis='interface_data_word'),reads=record.evidence)
        for m in value.get('methods',[]) if m['status']=='valid']
