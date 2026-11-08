"""Metadata-only preview at depth zero; optional bounded code expansion."""
import json
import sys
from dataclasses import replace
from memory_input import ProcessMemory
from presentation.runtime_cli import ArgumentParser
from shared.runtime_state import RuntimeBudget,RuntimeLimits,load_profile
from runtime_recovery.runtime_metadata import Limits
from reconstruction.code_recovery import CodeLimits
from reconstruction.code_recovery.disassemble import DecoderUnavailable
from reconstruction.control_flow.models import GraphLimits
from application.analysis_scope.cli import add_scope_arguments,scope_options
from application.analysis_scope.models import ScopeBudget
from application.analysis_scope.recovery import prepare_scope
from presentation.renderers.analysis_scope import write_text


def main(argv=None):
    parser=ArgumentParser(description='Classify recovered Go functions and preview analysis scope')
    for name in ('core','manifest','profile'):parser.add_argument('--'+name,required=True)
    parser.add_argument('--moduledata-address',action='append',type=lambda v:int(v,0))
    parser.add_argument('--function-name',action='append')
    parser.add_argument('--function-address',action='append',type=lambda v:int(v,0))
    parser.add_argument('--allgs-address',type=lambda v:int(v,0))
    parser.add_argument('--format',choices=('text','json'),default='text')
    add_scope_arguments(parser)
    for cls,prefix in ((RuntimeLimits,''),(CodeLimits,''),(GraphLimits,''),(Limits,'metadata_')):
        for name,value in vars(cls()).items():
            parser.add_argument('--'+(prefix+name).replace('_','-'),type=lambda v:int(v,0),default=value)
    try:
        args=parser.parse_args(argv);opts=scope_options(args);request=replace(opts['scope_request'],
            function_names=tuple(args.function_name or ()),function_addresses=tuple(args.function_address or ()))
        profile=load_profile(args.profile)
        def limits(cls,prefix=''):return cls(**{n:getattr(args,prefix+n) for n in vars(cls())})
        metadata=limits(Limits,'metadata_');runtime=limits(RuntimeLimits)
        code=limits(CodeLimits);graph=limits(GraphLimits)
        with ProcessMemory.open(args.core,args.manifest) as memory:
            if request.callee_depth:
                from application.control_flow_scoped import recover_scoped
                cf=recover_scoped(memory,args.moduledata_address,profile=profile,scope_request=request,
                    scope_limits=opts['scope_limits'],metadata_limits=metadata,runtime_limits=runtime,
                    code_limits=code,graph_limits=graph,allgs_address=args.allgs_address)
                report=cf.analysis_scope
            else:
                report=prepare_scope(memory,args.moduledata_address,profile=profile,request=request,
                    runtime_budget=RuntimeBudget(runtime),scope_budget=ScopeBudget(opts['scope_limits']),
                    metadata_limits=metadata,allgs_address=args.allgs_address)
        if args.format=='json':json.dump(report.to_dict(),sys.stdout,ensure_ascii=True,indent=2);print()
        else:write_text(report,sys.stdout)
        return 0 if report.complete else 2
    except (ValueError,OSError,DecoderUnavailable) as exc:
        print(json.dumps(dict(error=type(exc).__name__,message=str(exc))),file=sys.stderr);return 1


if __name__=='__main__':sys.exit(main())
