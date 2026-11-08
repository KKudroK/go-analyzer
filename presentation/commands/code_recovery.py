"""Readable assembly or JSON evidence for captured Go function code."""
import argparse
import json
import sys

from memory_input import ProcessMemory
from runtime_discovery.moduledata import parse_moduledata, scan_moduledata
from runtime_recovery.runtime_metadata import Limits
from runtime_recovery.runtime_metadata.functions import function_candidate_usable
from reconstruction.code_recovery.models import CodeLimits
from reconstruction.code_recovery.disassemble import DecoderUnavailable
from reconstruction.code_recovery.recovery import recover_modules


class ArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError(message)


def _write_text(reports, stream):
    first = True
    for report in reports:
        for item in report.functions:
            if not first:
                print(file=stream)
            first = False
            function = item.code.function
            entry = function.get('entry_pc')
            identity = f'0x{entry:x}' if entry is not None else f"#{function['index']}"
            name = function.get('name') or f'<이름 미복원: {identity}>'
            print(f'{name}\n\n복원코드',file=stream)
            for row in item.decoded.instructions:
                print(f"0x{row['address']:x}: {row['mnemonic']:<4} {row['op_str']}".rstrip(),file=stream)
            if not item.decoded.instructions:
                print('(복원된 명령어 없음)',file=stream)


def main(argv=None):
    parser = ArgumentParser(description='Extract and disassemble Go 1.26 amd64 function code from PodDump')
    parser.add_argument('--core',required=True)
    parser.add_argument('--manifest',required=True)
    parser.add_argument('--moduledata-address',action='append',type=lambda v:int(v,0))
    parser.add_argument('--function-address',action='append',type=lambda v:int(v,0))
    parser.add_argument('--function-name',action='append')
    parser.add_argument('--format',choices=('text','json'),default='text',
                        help='output format: text (default) or full JSON evidence')
    parser.add_argument('--max-module-candidates',type=int,default=4096)
    parser.add_argument('--max-pcheader-candidates',type=int,default=4096)
    for cls in (CodeLimits,Limits):
        for name,value in vars(cls()).items():
            parser.add_argument('--'+name.replace('_','-'),type=int,default=value)
    try:
        args = parser.parse_args(argv)
        limits = CodeLimits(**{n:getattr(args,n) for n in vars(CodeLimits())})
        metadata_limits = Limits(**{n:getattr(args,n) for n in vars(Limits())})
        if args.max_module_candidates < 1 or args.max_pcheader_candidates < 1:
            raise ValueError('discovery limits must be positive')
        if any(not 0 <= a < 1 << 64 for a in args.function_address or []):
            raise ValueError('function addresses must be inside the 64-bit address space')
        with ProcessMemory.open(args.core,args.manifest) as memory:
            if args.moduledata_address:
                addresses = list(dict.fromkeys(args.moduledata_address))
                truncated = len(addresses) > args.max_module_candidates
                addresses = addresses[:args.max_module_candidates]
                candidates = [parse_moduledata(memory,a) for a in addresses]
                discovery = dict(scope='specified_moduledata_addresses',scan_complete=not truncated,
                                 candidates=[c.to_dict() for c in candidates])
            else:
                scan = scan_moduledata(memory,max_candidates=args.max_module_candidates,
                                       max_pcheader_candidates=args.max_pcheader_candidates)
                discovery = scan.to_dict()
                candidates = [c for c in scan.candidates if function_candidate_usable(c)]
                addresses = [c.address for c in candidates]
                discovery['source_table_recovery_candidates'] = [
                    c.to_dict() for c in candidates if c.status=='invalid']
            reports = recover_modules(memory,addresses,function_names=args.function_name,
                function_addresses=args.function_address,limits=limits,metadata_limits=metadata_limits)
            unmatched = (reports[0].unmatched_selectors if reports else
                [dict(kind='name',value=n) for n in sorted(set(args.function_name or []))] +
                [dict(kind='address',value=a) for a in sorted(set(args.function_address or []))])
            active = [r for r in reports if r.functions]
            complete = (bool(active) and discovery['scan_complete'] and all(r.complete for r in active)
                        and all(r.source_complete and not r.issues and not r.unmatched_selectors for r in reports))
            if args.format == 'json':
                output = dict(layout_profile='go1.26-linux-amd64',detected_go_version=None,
                    complete=bool(complete),process=dict(pid=memory.pid,starttime=memory.starttime,
                    capture_complete=memory.capture_complete,core=str(args.core)),discovery=discovery,
                    unmatched_selectors=unmatched,modules=[r.to_dict() for r in reports])
        if args.format == 'json':
            json.dump(output,sys.stdout,ensure_ascii=True,indent=2)
            print()
        else:
            _write_text(reports,sys.stdout)
            if not complete:
                print(json.dumps(dict(error='IncompleteCodeRecovery',
                    message='분석이 완료되지 않았습니다. 상세 결과는 --format json으로 확인하세요.',
                    unmatched_selectors=unmatched),ensure_ascii=False),file=sys.stderr)
        return 0 if complete else 2
    except (ValueError,OSError,DecoderUnavailable) as exc:
        print(json.dumps(dict(error=type(exc).__name__,message=str(exc))),file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
