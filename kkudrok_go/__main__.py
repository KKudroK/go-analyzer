"""Inspect PodDump inputs or read process virtual addresses as JSON."""
import argparse
import json
import sys
from dataclasses import asdict

from . import MemoryReadError, ProcessMemory


def number(value):
    return int(value, 0)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Read-only PodDump memory input')
    commands = parser.add_subparsers(dest='command', required=True)
    for name in ('inspect', 'read'):
        command = commands.add_parser(name)
        command.add_argument('--core', required=True, help='PodDump PID_starttime.core[.partial]')
        command.add_argument('--manifest', required=True, help='matching PodDump manifest.json')
        if name == 'inspect':
            command.add_argument('--mappings', action='store_true', help='include original mappings and captured ranges')
        else:
            command.add_argument('--address', type=number, required=True, help='virtual address, decimal or 0x...')
            command.add_argument('--size', type=number, required=True, help='byte count, at most 16 MiB')
            command.add_argument('--partial', action='store_true', help='preserve positioned fragments around gaps')
    args = parser.parse_args(argv)
    try:
        with ProcessMemory.open(args.core, args.manifest) as memory:
            if args.command == 'inspect':
                value = memory.summary()
                if args.mappings:
                    value['mappings'] = [asdict(m) for m in memory.mappings]
                    value['captured_ranges'] = [asdict(r) for r in memory.captured_ranges]
                status = 0
            elif args.partial:
                result = memory.read_partial(args.address, args.size)
                value, status = result.to_dict(), 0 if result.complete else 2
            else:
                data = memory.read(args.address, args.size)
                value = dict(address=args.address, size=args.size, status='complete', hex=data.hex())
                status = 0
        print(json.dumps(value, ensure_ascii=True, indent=2))
        return status
    except MemoryReadError as exc:
        value = exc.result.to_dict()
        value.pop('fragments')
        value.update(error=type(exc).__name__, message=str(exc))
        print(json.dumps(value, ensure_ascii=True, indent=2))
        return 2
    except (ValueError, OSError) as exc:
        print(json.dumps(dict(error=type(exc).__name__, message=str(exc)), ensure_ascii=True), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
