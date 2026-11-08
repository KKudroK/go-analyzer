"""Read current-frame storage without naming source locals or replaying execution."""
from shared.analysis import AdvancedLimit


def read_slot(item, address, size, read, link, *, pointer=False, target_type=None, budget):
    budget.take('call_observations')
    item.update(size=size, status='observed', value=None, object=None)
    try:
        if type(size) is not int or not 0 < size <= 256: raise ValueError('observation_value_size_limit')
        raw, evidence = read(address, size)
        item['read_evidence'] = evidence
        if len(raw) != size: raise ValueError('partial_memory_read')
        value = int.from_bytes(raw, 'little')
        item.update(value=value, bytes_hex=raw.hex())
        if size == 8: item['object'] = link.resolve(value, pointer=pointer, target_type=target_type, budget=budget)
    except (ValueError, OSError) as exc:
        item.update(status='unavailable', reason=str(exc))
        if hasattr(exc, 'evidence'): item['read_evidence'] = exc.evidence
    return item


def frame_origins(frame):
    # amd64: return_slot is entry SP; saved BP is immediately below it.
    argp = frame.return_slot + 8
    varp = frame.return_slot - 8 if frame.return_slot > frame.sp else frame.return_slot
    return argp, varp


def metadata_values(result, frame, metadata, *, read, link, budget):
    if frame.status != 'valid' or frame.return_slot is None: return
    argp, varp = frame_origins(frame)
    seen = {(v['storage'].get('address'), v.get('size')) for v in result['values'] if v['storage'].get('address') is not None}
    info, live = metadata.get('arg_info', {}), metadata.get('arg_live', {})
    args_map = metadata.get('args_pointer_map', {})
    offsets = set(args_map.get('pointer_offsets', ())) if args_map.get('status') == 'valid' else set()
    pointer_evidence = dict(kind='compiler_GC_pointer_location', status='candidate',
        selection_pc=metadata.get('gc_pc',metadata.get('pc')), liveness_proven=False)
    if info.get('status') == 'valid' and live.get('status') == 'valid' and not info.get('truncated'):
        for i, slot in enumerate(info.get('slots', ())):
            size, off = slot['size'], slot['offset']
            if slot.get('live') is not True or size == 0 or (argp+off, size) in seen: continue
            item = dict(role='argument_component', index=i, component_index=i, argument_index=None,
                type=None, signature_status='unavailable', component='',
                storage=dict(kind='live_argument_component', address=argp+off, argp_offset=off),
                basis='compiler_arg_spill_liveness; current_value_not_original_call')
            if size == 8 and off in offsets: item['pointer_evidence'] = dict(pointer_evidence)
            result['values'].append(read_slot(item, argp+off, size, read, link, budget=budget))
    locations = {}
    def location(address, basis, role, local=False):
        if local and not frame.sp <= address <= varp-8:
            issue = 'pointer_location_outside_physical_frame'
            if issue not in result['issues']: result['issues'].append(issue)
            return
        row = locations.setdefault(address, dict(address=address, role='local_or_argument_pointer_candidate',
            variable_role=role, type=None, basis=basis, bases=[], liveness='compiler_location_candidate'))
        row['bases'].append(basis)
        if row['variable_role'] != role: row['variable_role'] = 'overlapping_pointer_roles'
    for key, role in (('args_pointer_map', 'argument_or_result_pointer'), ('locals_pointer_map', 'local_pointer')):
        data = metadata.get(key, {})
        if data.get('status') != 'valid': continue
        origin = argp if key == 'args_pointer_map' else varp-data['bits']*8
        for off in data.get('pointer_offsets', ()):
            budget.take('call_observations')
            location(origin+off, key, role, key == 'locals_pointer_map')
    objects = metadata.get('stack_objects', {})
    if objects.get('status') == 'valid':
        for obj in objects.get('records', ()):
            start = (varp if obj['origin'] == 'varp' else argp) + obj['offset']
            if obj['origin'] == 'varp' and not frame.sp <= start <= start+obj['size'] <= varp:
                result['issues'].append('stack_object_outside_physical_frame');continue
            for off in obj['pointer_offsets']:
                budget.take('call_observations')
                location(start+off, 'stack_object_pointer', 'stack_object_pointer', obj['origin'] == 'varp')
    for address, item in locations.items():
        item['storage'] = dict(kind='gc_pointer_slot', address=address)
        item['pointer_evidence'] = dict(pointer_evidence)
        # GC shape at a captured PC is evidence for a location, not proof of
        # variable liveness at an arbitrary instruction or in an atomic capture.
        spill = next((slot for slot in info.get('slots', ()) if slot['offset'] == address-argp and slot['size'] == 8), None)
        if 'args_pointer_map' in item['bases'] and spill is not None and spill.get('live') is not True:
            item.update(size=8, status='unavailable', value=None, object=None, reason='argument_spill_not_live')
            result['local_candidates'].append(item)
        else:
            result['local_candidates'].append(read_slot(item, address, 8, read, link, budget=budget))


def machine_values(result, df, frame, regs, *, hardware, read, link, budget):
    if not hardware or not df.status.convergence: return
    state = df.observed_states.get(frame.raw_pc)
    if state is None: return
    def provenance(ident):
        v = df.values.get(ident, {})
        return dict(value_id=ident, revision=df.revision, identity=list(df.identity),
                    definition_pc=v.get('pc'), instruction_evidence=v.get('evidence'), kind=v.get('kind'))
    for name, ident in state.get('registers', {}).items():
        if name in ('rsp', 'rbp', 'r14', 'rip') or name not in regs: continue
        v = df.values.get(ident, {});width = v.get('width', 0)
        if not 0 < width <= 128 or width % 8: continue
        budget.take('call_observations')
        value = regs[name] & ((1 << width)-1)
        result['machine_values'].append(dict(role='machine_value', variable_role='unknown',
            generated_name='value_'+ident, ssa=provenance(ident), size=width//8,
            storage=dict(kind='hardware_register', register=name), value=value, status='observed',
            basis='current_pc_register_and_ssa_definition',
            object=link.resolve(value, pointer=False, budget=budget) if width == 64 else None))
    if frame.return_slot is None: return
    sp = df.values.get(state.get('registers', {}).get('rsp'), {}).get('address')
    if not sp or sp.get('base') != 'entry_sp' or frame.return_slot+sp['offset'] != frame.sp:
        if state.get('cells'): result['issues'].append('static_stack_anchor_unproven')
        return
    _, varp = frame_origins(frame)
    # Memory SSA is byte based. Group only complete writes from the same value.
    cells = {c['offset']:c['value'] for c in state.get('cells', ()) if c['base'] == 'entry_sp'}
    for raw_offset, ident in sorted(cells.items()):
        budget.take('call_observations')
        cell = df.values.get(ident, {});operands = cell.get('operands', ())
        if cell.get('kind') != 'memory_byte' or cell.get('detail', {}).get('source_bit') != 0 or len(operands) != 1: continue
        value_id = operands[0];value = df.values.get(value_id, {});size = value.get('width', 0)//8
        if not 0 < size <= 16: continue
        complete = True
        for i in range(size):
            part = df.values.get(cells.get((raw_offset+i) & ((1 << 64)-1)), {})
            if (part.get('kind') != 'memory_byte' or part.get('operands') != [value_id]
                    or (part.get('detail') or {}).get('source_bit') != i*8): complete = False;break
        offset = raw_offset if raw_offset < 1 << 63 else raw_offset-(1 << 64)
        address = frame.return_slot+offset
        if not complete or not frame.sp <= address <= address+size <= varp: continue
        item = dict(role='machine_value', variable_role='unknown', generated_name='value_'+value_id,
            ssa=provenance(value_id), storage=dict(kind='stack_cell', address=address, entry_sp_offset=offset),
            basis='current_pc_stack_cell_and_ssa_definition')
        result['machine_values'].append(read_slot(item, address, size, read, link, budget=budget))


def finish_observation(result, metadata):
    if metadata.get('status') in ('partial', 'invalid', 'unavailable'):
        result['issues'].append('metadata_'+metadata['status'])
    rows = result['values'] + result['local_candidates'] + result['machine_values']
    if any(v['status'] == 'unavailable' or (v.get('object') or {}).get('status') == 'partial' for v in rows) or result['issues']:
        result['status'] = 'partial'
    result['coverage'] = dict(source_variable_names=False, all_locals=False, original_argument_values=False,
        machine_state='current_pc' if result['machine_values'] else 'unavailable',
        metadata=metadata.get('status', 'unavailable'), snapshot_consistency='unproven')
    return result
