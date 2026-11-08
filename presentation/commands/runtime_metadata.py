"""JSON CLI for Go 1.26 static function and type metadata."""
import argparse
import json
import sys

from memory_input import ProcessMemory
from runtime_discovery.moduledata import parse_moduledata, scan_moduledata
from runtime_recovery.runtime_metadata import Limits, recover_functions, recover_types, recover_pc_metadata, lookup_pc
from runtime_recovery.runtime_metadata.functions import function_candidate_usable


def query_modules(reports, pc, discovery_complete):
    """Keep cross-module ownership ambiguity visible instead of choosing the first hit."""
    queries = [lookup_pc(report, pc).to_dict() for report in reports]
    matches = [q for q in queries if q['reason'] != 'function_not_found']
    if len(matches) == 1:
        result = matches[0]
    else:
        result = dict(pc=pc, status='invalid' if matches else 'unavailable',
                      reason='ambiguous_module_ownership' if matches else 'function_not_found',
                      function=None, fields={}, candidates=matches)
    result['report_complete'] = bool(reports) and all(r.complete for r in reports)
    result['discovery_complete'] = discovery_complete
    result['pc_kind'] = 'instruction_pc; no_return_address_adjustment'
    return result


class ArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError(message)


def main(argv=None):
    parser = ArgumentParser(description='Recover Go 1.26 amd64 function and type metadata from PodDump')
    parser.add_argument('--core', required=True)
    parser.add_argument('--manifest', required=True)
    parser.add_argument('--moduledata-address', action='append', type=lambda x: int(x, 0))
    parser.add_argument('--only', choices=('all','functions','types'), default='all')
    parser.add_argument('--pc-metadata', action='store_true', help='decode PC-specific SP/file/line intervals')
    parser.add_argument('--pc', action='append', type=lambda x: int(x, 0),
                        help='query an instruction PC; repeatable; enables --pc-metadata')
    parser.add_argument('--max-module-candidates', type=int, default=4096)
    parser.add_argument('--max-pcheader-candidates', type=int, default=4096)
    for name, value in vars(Limits()).items():
        parser.add_argument('--'+name.replace('_','-'), type=int, default=value)
    try:
        args = parser.parse_args(argv)
        limits = Limits(**{name:getattr(args,name) for name in vars(Limits())})
        pc_enabled = args.pc_metadata or bool(args.pc)
        if pc_enabled and args.only == 'types':
            raise ValueError('--only types cannot be combined with PC metadata options')
        if any(not 0 <= pc < 1 << 64 for pc in args.pc or []):
            raise ValueError('PC must be inside the 64-bit address space')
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
                candidates = [c for c in scan.candidates
                              if c.status != 'invalid' or pc_enabled and function_candidate_usable(c)]
                if pc_enabled:
                    # These candidates remain invalid; expose the exact rejected
                    # source links even though independent PC fields can survive.
                    discovery['source_table_recovery_candidates'] = [
                        c.to_dict() for c in candidates if c.status == 'invalid']
                addresses = [c.address for c in candidates]
            reports = []
            pc_reports = []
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
                if pc_enabled:
                    pc_report = recover_pc_metadata(memory, candidate.address, limits=limits)
                    pc_reports.append(pc_report)
                    module['pc_metadata'] = pc_report.to_dict()
                    complete = complete and pc_report.complete
                reports.append(module)
            queries = [query_modules(pc_reports, pc, discovery['scan_complete']) for pc in args.pc or []]
            complete = complete and all(q['status'] == 'valid' for q in queries)
            output = dict(layout_profile='go1.26-linux-amd64', detected_go_version=None,
                          complete=bool(complete),
                          process=dict(pid=memory.pid,starttime=memory.starttime,core=str(args.core),
                                       capture_complete=memory.capture_complete),
                          discovery=discovery, modules=reports)
            if args.pc:
                output['pc_queries'] = queries
        print(json.dumps(output, ensure_ascii=True, indent=2))
        return 0 if complete else 2
    except (ValueError, OSError) as exc:
        print(json.dumps(dict(error=type(exc).__name__, message=str(exc))), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
