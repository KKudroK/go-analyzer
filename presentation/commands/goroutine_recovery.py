import json,sys
from memory_input import ProcessMemory
from shared.runtime_state import load_profile
from presentation.runtime_cli import parser_for,limits_from
from runtime_recovery.goroutine_recovery.recovery import recover_goroutines
from presentation.renderers.goroutine_recovery import render_text

def main(argv=None):
    p=parser_for('Recover Go goroutines from PodDump user memory')
    p.add_argument('--allgs-address',type=lambda s:int(s,0));p.add_argument('--unwind',action='store_true')
    try:
        a=p.parse_args(argv);profile=load_profile(a.profile);limits=limits_from(a)
        with ProcessMemory.open(a.core,a.manifest) as memory:
            report=recover_goroutines(memory,a.moduledata_address,profile=profile,allgs_address=a.allgs_address,
                unwind=a.unwind,limits=limits,fallback=a.fallback_writable)
        print(json.dumps(report.to_dict(),ensure_ascii=True,indent=2) if a.format=='json' else render_text(report))
        return 0 if report.complete else 2
    except (ValueError,OSError) as exc:
        print(json.dumps(dict(error=type(exc).__name__,message=str(exc))),file=sys.stderr);return 1

if __name__=='__main__':sys.exit(main())
