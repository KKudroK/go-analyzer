import json
import sys
from dataclasses import replace
from memory_input import ProcessMemory
from presentation.runtime_cli import ArgumentParser
from shared.runtime_state import RuntimeLimits,load_profile
from application.session import AnalysisSettings
from runtime_recovery.runtime_metadata import Limits
from reconstruction.code_recovery import CodeLimits
from reconstruction.code_recovery.disassemble import DecoderUnavailable
from reconstruction.control_flow.models import GraphLimits
from application.analysis_scope.cli import add_scope_arguments,scope_options
from application.code_analysis.models import AdvancedLimits
from application.code_analysis.recovery import analyze_code
from presentation.renderers.code_analysis import write_text

def main(argv=None):
    parser=ArgumentParser(description='Go 1.26 amd64 IR, data-flow, calls, taint and pseudocode')
    parser.add_argument('--core',required=True);parser.add_argument('--manifest',required=True)
    parser.add_argument('--profile',required=True)
    parser.add_argument('--stage',choices=('ir','dataflow','calls','taint','pseudocode'),required=True)
    parser.add_argument('--pseudocode-style',choices=('machine','go'),help='pseudocode presentation (default: machine)')
    parser.add_argument('--moduledata-address',action='append',type=lambda v:int(v,0))
    parser.add_argument('--function-name',action='append')
    parser.add_argument('--function-address',action='append',type=lambda v:int(v,0))
    parser.add_argument('--with-goroutines',action='store_true')
    parser.add_argument('--with-objects',action='store_true')
    parser.add_argument('--signature-file')
    parser.add_argument('--taint-policy')
    parser.add_argument('--allspans-address',type=lambda v:int(v,0))
    parser.add_argument('--mheap-address',type=lambda v:int(v,0))
    parser.add_argument('--allgs-address',type=lambda v:int(v,0))
    parser.add_argument('--format',choices=('text','json'),default='text')
    groups=((CodeLimits,''),(RuntimeLimits,''),(GraphLimits,''),(Limits,'metadata_'),(AdvancedLimits,''))
    phase1={'max_ir_ops','max_expression_nodes','max_ssa_values','max_memory_cells','max_def_use_edges','max_worklist_updates','max_block_updates'}
    for cls,prefix in groups:
        for name,value in vars(cls()).items():
            parser.add_argument('--'+(prefix+name).replace('_','-'),type=lambda v:int(v,0),default=value)
    add_scope_arguments(parser)
    try:
        args=parser.parse_args(argv)
        if args.pseudocode_style is not None and args.stage!='pseudocode':raise ValueError('--pseudocode-style requires --stage pseudocode')
        def limits(cls,prefix=''):
            return cls(**{n:getattr(args,prefix+n) for n in vars(cls()) if hasattr(args,prefix+n)})
        scope=scope_options(args)
        request=replace(scope['scope_request'],function_names=tuple(args.function_name or ()),function_addresses=tuple(args.function_address or ()))
        hints=None
        if args.signature_file:
            with open(args.signature_file,'rb') as source:raw=source.read(1024*1024+1)
            if len(raw)>1024*1024:raise ValueError('signature file size limit')
            hints=json.dumps(json.loads(raw),sort_keys=True,separators=(',',':'))
        if args.stage not in ('calls','taint','pseudocode') and (args.with_objects or hints is not None):raise ValueError('--with-objects/--signature-file require --stage calls, taint or pseudocode')
        policy=None
        if args.taint_policy:
            with open(args.taint_policy,'rb') as source:raw=source.read(1024*1024+1)
            if len(raw)>1024*1024:raise ValueError('taint policy size limit')
            policy=json.dumps(json.loads(raw),sort_keys=True,separators=(',',':'))
        if args.stage=='taint' and policy is None:raise ValueError('--stage taint requires --taint-policy')
        if policy is not None and args.stage not in ('taint','pseudocode'):raise ValueError('--taint-policy requires taint or pseudocode stage')
        settings=AnalysisSettings(taint_policy_json=policy,module_addresses=args.moduledata_address,scope_request=request,scope_limits=scope['scope_limits'],
            runtime_limits=limits(RuntimeLimits),metadata_limits=limits(Limits,'metadata_'),code_limits=limits(CodeLimits),
            graph_limits=limits(GraphLimits),advanced_limits=limits(AdvancedLimits),with_goroutines=args.with_goroutines,
            allgs_address=args.allgs_address,allspans_address=args.allspans_address,mheap_address=args.mheap_address,
            with_objects=args.with_objects,signature_hints_json=hints,pseudocode_style=args.pseudocode_style or 'machine')
        profile=load_profile(args.profile)
        with ProcessMemory.open(args.core,args.manifest) as memory:
            report=analyze_code(memory,profile=profile,settings=settings,stage=args.stage)
        if args.format=='json':json.dump(report.to_dict(),sys.stdout,ensure_ascii=True,indent=2);print()
        else:
            write_text(report,sys.stdout)
            if not report.complete:print('부분 결과입니다. --format json으로 단계별 상태·경계·증거를 확인하세요.',file=sys.stderr)
        return 0 if report.complete else 2
    except (ValueError,OSError,DecoderUnavailable) as exc:
        print(json.dumps(dict(error=type(exc).__name__,message=str(exc))),file=sys.stderr);return 1
if __name__=='__main__':sys.exit(main())
