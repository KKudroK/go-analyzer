"""Candidates retain the typed view and funcval address; ownership is checked later."""
def bindings_from_function_value(record):
    value=record.value or {}
    if record.kind!='func' or record.status!='valid' or value.get('nil') or not value.get('code_address'):return []
    return [dict(kind='typed_funcval',code_address=value['code_address'],type_address=record.view.type_address,
        context=dict(view_id=record.id,slot_address=record.view.address,type_basis=record.view.type_basis,
            funcval_address=value['funcval_address'],closure_context_register='rdx',closure_environment='uninterpreted'),
        reads=record.evidence)]
