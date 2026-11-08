"""Ordinary amd64 Go frames; special stack transitions stop explicitly."""
from shared.runtime_state import BudgetExceeded
from shared.runtime_state.reader import read_evidence,integer
from .models import FrameRecord

def unwind_goroutine(memory,g,context,pc_reports,*,profile,budget):
    frames=[];context.unwind_status='partial'
    if context.status!='valid':
        context.unwind_status=context.status;context.stop_reason=context.reason;return frames
    pc,sp,kind=context.raw_pc,context.sp,context.pc_kind;seen=set()
    special=profile.constants['func_ids']
    forbidden={special[n] for n in ('FuncID_asmcgocall','FuncID_asyncPreempt','FuncID_cgocallback',
        'FuncID_debugCallV2','FuncID_gogo','FuncID_gopanic','FuncID_handleAsyncEvent','FuncID_mcall',
        'FuncID_morestack','FuncID_mstart','FuncID_sigpanic','FuncID_systemstack','FuncID_systemstack_switch')}
    def stop(reason,status='partial'):
        context.stop_reason=reason;context.unwind_status=status
    try:
        while len(frames)<budget.limits.max_frames_per_g:
            if (pc,sp) in seen:stop('frame_cycle');break
            seen.add((pc,sp))
            query=pc_reports.lookup(pc)
            if query is None:stop('unknown_or_ambiguous_pc');break
            meta=query['metadata']
            entry=query['function']['entry_pc']
            sympc=pc-1 if kind=='return' and pc>entry else pc
            symbol=pc_reports.lookup(sympc)
            budget.take('frames')
            frame=FrameRecord(len(frames),pc,sympc,kind,sp,query['function'],
                              source=(symbol or query)['fields'],inline=(symbol or query).get('inline',{}))
            frames.append(frame)
            if not meta:stop('missing_func_metadata');break
            if meta['flags'] & profile.constants['top_frame']:
                frame.status='valid';stop('top_frame','valid');break
            if meta['flags'] & profile.constants['sp_write']:stop('sp_write','unsupported');break
            if meta['func_id'] in forbidden:stop('special_runtime_frame','unsupported');break
            delta=query['fields'].get('sp_delta',{})
            if delta.get('status')!='valid' or delta.get('value') is None:stop('pcsp_unavailable');break
            delta=delta['value'];slot=sp+delta
            if delta<0 or slot%8 or not g.stack_lo<=sp<=slot<slot+8<=g.stack_hi:
                stop('return_slot_outside_stack');break
            frame.return_slot=slot
            r=read_evidence(memory,slot,8,budget=budget);frame.evidence=r.to_dict()
            value=integer(r,slot,8)
            if value is None:stop('return_slot_missing');break
            frame.return_pc=value;frame.frame_end=slot+8;frame.status='valid'
            if not value:stop('zero_return_pc');break
            pc,sp,kind=value,slot+8,'return'
        else:stop('frames_per_g_limit')
    except BudgetExceeded as exc:stop(str(exc))
    return frames
