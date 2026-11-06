"""JSON CLI for Go 1.26 static function and type metadata."""
import argparse
import json
import sys

from memory_input import ProcessMemory
from moduledata import parse_moduledata, scan_moduledata
from . import Limits, recover_functions, recover_types


class ArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError(message)


def main(argv=None):
    parser = ArgumentParser(description='Recover Go 1.26 amd64 function and type metadata from PodDump')
    parser.add_argument('--core', required=True)
    parser.add_argument('--manifest', required=True)
    parser.add_argument('--moduledata-address', action='append', type=lambda x: int(x, 0))
    parser.add_argument('--only', choices=('all','functions','types'), default='all')
    parser.add_argument('--max-module-candidates', type=int, default=4096)
    parser.add_argument('--max-pcheader-candidates', type=int, default=4096)
    for name, value in vars(Limits()).items():
        parser.add_argument('--'+name.replace('_','-'), type=int, default=value)
    try:
        args = parser.parse_args(argv)
        limits = Limits(**{name:getattr(args,name) for name in vars(Limits())})
        if args.max_module_candidates < 1 or args.max_pcheader_candidates < 1:
            raise ValueError('discovery limits must be positive')
        with ProcessMemory.open(args.core, args.manifest) as memory:
            if args.moduledata_address:
                addresses = list(dict.fromkeys(args.moduledata_address))
                truncated = len(addresses) > args.max_module_candidates
                addresses = addresses[:args.max_module_candidates]
                candidates = [parse_moduledata(memory, a) for a in addresses]
                discovery = dict(scope='specified_moduledata_addresses', scan_complete=not truncated,
                                 candidates=[c.to_dict() for c in candidates])
            else:
                scan = scan_moduledata(memory, max_candidates=args.max_module_candidates,
                                       max_pcheader_candidates=args.max_pcheader_candidates)
                discovery = scan.to_dict()
                candidates = [c for c in scan.candidates if c.status != 'invalid']
                addresses = [c.address for c in candidates]
            reports = []
            complete = bool(candidates) and discovery['scan_complete']
            for candidate in candidates:
                module = dict(address=candidate.address, source_status=candidate.status)
                if args.only in ('all','functions'):
                    functions = recover_functions(memory, candidate.address, limits=limits)
                    module['functions'] = functions.to_dict()
                    complete = complete and functions.complete
                if args.only in ('all','types'):
                    types = recover_types(memory, candidate.address, module_addresses=addresses, limits=limits)
                    module['types'] = types.to_dict()
                    complete = complete and types.complete
                reports.append(module)
            output = dict(layout_profile='go1.26-linux-amd64', detected_go_version=None,
                          complete=bool(complete),
                          process=dict(pid=memory.pid,starttime=memory.starttime,core=str(args.core),
                                       capture_complete=memory.capture_complete),
                          discovery=discovery, modules=reports)
        print(json.dumps(output, ensure_ascii=True, indent=2))
        return 0 if complete else 2
    except (ValueError, OSError) as exc:
        print(json.dumps(dict(error=type(exc).__name__, message=str(exc))), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
