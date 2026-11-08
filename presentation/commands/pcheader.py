"""Discover standard Go 1.26-profile pcHeaders; output recovery evidence as JSON."""
import argparse
import json
import sys

from memory_input import ProcessMemory
from runtime_discovery.pcheader import parse_pcheader, scan_pcheaders


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        # Exit 2 is reserved for an unsuccessful/incomplete analysis result.
        raise ValueError(message)


def main(argv=None):
    parser = _ArgumentParser(description='Go pcHeader discovery and recovery (Go 1.26 x86-64 profile)')
    parser.add_argument('--core', required=True)
    parser.add_argument('--manifest', required=True)
    parser.add_argument('--address', type=lambda value: int(value, 0),
                        help='inspect this virtual address instead of scanning')
    parser.add_argument('--chunk-size', type=lambda value: int(value, 0), default=1024*1024)
    parser.add_argument('--max-candidates', type=int, default=4096,
                        help='stop explicitly after this many magic matches, including rejected candidates')
    parser.add_argument('--include-rejected', action='store_true',
                        help='include rejected candidate details (counts are always shown)')
    try:
        args = parser.parse_args(argv)
        with ProcessMemory.open(args.core, args.manifest) as memory:
            if args.address is not None:
                candidate = parse_pcheader(memory, args.address)
                value = candidate.to_dict()
                status = 0 if candidate.status == 'valid' else 2
            else:
                result = scan_pcheaders(memory, chunk_size=args.chunk_size, max_candidates=args.max_candidates)
                value = result.to_dict(include_rejected=args.include_rejected)
                status = 0 if result.scan_complete and result.valid_candidates else 2
            value['process'] = dict(pid=memory.pid, starttime=memory.starttime,
                                    core=str(args.core), capture_complete=memory.capture_complete)
        print(json.dumps(value, ensure_ascii=True, indent=2))
        return status
    except (ValueError, OSError) as exc:
        print(json.dumps(dict(error=type(exc).__name__, message=str(exc))), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
