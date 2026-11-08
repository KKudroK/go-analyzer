"""Go 1.26 moduledata prefix recovery and link validation as JSON."""
import argparse
import json
import sys

from memory_input import ProcessMemory
from runtime_discovery.moduledata import parse_moduledata, scan_moduledata


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError(message)


def main(argv=None):
    parser = _ArgumentParser(description='Go 1.26 amd64 moduledata discovery and link validation')
    parser.add_argument('--core', required=True)
    parser.add_argument('--manifest', required=True)
    parser.add_argument('--address', type=lambda value: int(value,0), help='inspect one moduledata address')
    parser.add_argument('--pcheader-address', action='append', type=lambda value: int(value,0),
                        help='use this anchor instead of automatic pcHeader search; repeat for multiple anchors')
    parser.add_argument('--chunk-size', type=lambda value: int(value,0), default=1024*1024)
    parser.add_argument('--max-candidates', type=int, default=4096)
    parser.add_argument('--max-pcheader-candidates', type=int, default=4096)
    parser.add_argument('--max-text-sections', type=int, default=4096)
    parser.add_argument('--include-rejected', action='store_true')
    try:
        args = parser.parse_args(argv)
        if args.address is not None and len(args.pcheader_address or []) > 1:
            raise ValueError('direct moduledata inspection accepts at most one pcHeader anchor')
        with ProcessMemory.open(args.core,args.manifest) as memory:
            if args.address is not None:
                result = parse_moduledata(memory,args.address,
                    pcheader_address=args.pcheader_address[0] if args.pcheader_address else None,
                    max_text_sections=args.max_text_sections)
                value = result.to_dict()
                status = 0 if result.status == 'valid' else 2
            else:
                result = scan_moduledata(memory,pcheader_addresses=args.pcheader_address,
                    chunk_size=args.chunk_size,max_candidates=args.max_candidates,
                    max_pcheader_candidates=args.max_pcheader_candidates,max_text_sections=args.max_text_sections)
                value = result.to_dict(include_rejected=args.include_rejected)
                status = 0 if result.scan_complete and result.valid_candidates else 2
            value['process'] = dict(pid=memory.pid,starttime=memory.starttime,core=str(args.core),
                                    capture_complete=memory.capture_complete)
        print(json.dumps(value,ensure_ascii=True,indent=2))
        return status
    except (ValueError,OSError) as exc:
        print(json.dumps(dict(error=type(exc).__name__,message=str(exc))),file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
