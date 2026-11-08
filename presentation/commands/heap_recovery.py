import json,sys
from memory_input import ProcessMemory
from shared.runtime_state import load_profile,RuntimeBudget,BudgetExceeded
from presentation.runtime_cli import parser_for,limits_from
from runtime_recovery.heap_recovery.recovery import recover_heap
from presentation.renderers.heap_recovery import render_text

def main(argv=None):
    p=parser_for('Recover Go spans and allocation slots from PodDump user memory')
    p.add_argument('--allspans-address',type=lambda s:int(s,0));p.add_argument('--mheap-address',type=lambda s:int(s,0))
    p.add_argument('--stack-references',action='store_true');p.add_argument('--allgs-address',type=lambda s:int(s,0))
    try:
        a=p.parse_args(argv);profile=load_profile(a.profile);budget=RuntimeBudget(limits_from(a))
        with ProcessMemory.open(a.core,a.manifest) as memory:
            report=recover_heap(memory,a.moduledata_address,profile=profile,allspans_address=a.allspans_address,
                mheap_address=a.mheap_address,preview_bytes=a.preview_bytes,budget=budget,fallback=a.fallback_writable)
            if a.stack_references:
                from runtime_recovery.goroutine_recovery import recover_goroutines
                from runtime_recovery.heap_recovery.references import match_stack_references
                report.references_complete=False
                try:
                    gs=recover_goroutines(memory,a.moduledata_address,profile=profile,allgs_address=a.allgs_address,
                        unwind=True,budget=budget,fallback=a.fallback_writable)
                    report.pointer_candidates=match_stack_references(memory,gs,report,profile=profile,budget=budget)
                    report.references_complete=report.references_complete and gs.complete and report.allocation_complete
                    report.scope['goroutine_reference_status']=dict(complete=gs.complete,issues=gs.issues)
                except BudgetExceeded as exc:report.issues.append(str(exc))
                report.usage=budget.summary()
        print(json.dumps(report.to_dict(),ensure_ascii=True,indent=2) if a.format=='json' else render_text(report))
        return 0 if report.complete else 2
    except (ValueError,OSError) as exc:
        print(json.dumps(dict(error=type(exc).__name__,message=str(exc))),file=sys.stderr);return 1

if __name__=='__main__':sys.exit(main())
