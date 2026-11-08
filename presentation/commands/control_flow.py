"""CFG and optional snapshot context from PodDump user memory."""
import json
import sys
from memory_input import ProcessMemory
from presentation.runtime_cli import ArgumentParser
from shared.runtime_state import RuntimeLimits, load_profile
from runtime_recovery.runtime_metadata import Limits
from reconstruction.code_recovery import CodeLimits
from reconstruction.code_recovery.disassemble import DecoderUnavailable
from reconstruction.control_flow.models import GraphLimits
from application.control_flow_recovery import recover_control_flow
from presentation.renderers.control_flow import write_text
from application.analysis_scope.cli import add_scope_arguments,scope_options


def main(argv=None):
    parser = ArgumentParser(description='Recover Go 1.26 amd64 control flow and observed PCs')
    parser.add_argument('--core',required=True)
    parser.add_argument('--manifest',required=True)
    parser.add_argument('--profile',required=True)
    parser.add_argument('--moduledata-address',action='append',type=lambda v:int(v,0))
    parser.add_argument('--function-address',action='append',type=lambda v:int(v,0))
    parser.add_argument('--function-name',action='append')
    parser.add_argument('--with-goroutines',action='store_true')
    parser.add_argument('--allgs-address',type=lambda v:int(v,0))
    parser.add_argument('--format',choices=('text','json'),default='text')
    for cls,prefix in ((CodeLimits,''),(RuntimeLimits,''),(GraphLimits,''),(Limits,'metadata_')):
        for name,value in vars(cls()).items():
            parser.add_argument('--'+(prefix+name).replace('_','-'),type=lambda v:int(v,0),default=value)
    add_scope_arguments(parser,control=True)
    try:
        args = parser.parse_args(argv)
        def limits(cls,prefix=''):
            return cls(**{n:getattr(args,prefix+n) for n in vars(cls())})
        profile = load_profile(args.profile)
        options = dict(profile=profile,function_names=args.function_name,function_addresses=args.function_address,
            with_goroutines=args.with_goroutines,allgs_address=args.allgs_address,
            code_limits=limits(CodeLimits),runtime_limits=limits(RuntimeLimits),
            graph_limits=limits(GraphLimits),metadata_limits=limits(Limits,'metadata_'))
        options.update(scope_options(args,control=True))
        with ProcessMemory.open(args.core,args.manifest) as memory:
            report = recover_control_flow(memory,args.moduledata_address,**options)
        if args.format == 'json':
            json.dump(report.to_dict(),sys.stdout,ensure_ascii=True,indent=2)
            print()
        else:
            write_text(report,sys.stdout)
            if not report.complete:
                print(json.dumps(dict(error='IncompleteControlFlow',completion=report.completion,
                    issues=report.issues,unmatched_selectors=report.unmatched_selectors,
                    message='부분 결과입니다. 상세 증거는 --format json으로 확인하세요.'),ensure_ascii=False),file=sys.stderr)
        return 0 if report.complete else 2
    except (ValueError,OSError,DecoderUnavailable) as exc:
        print(json.dumps(dict(error=type(exc).__name__,message=str(exc))),file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
