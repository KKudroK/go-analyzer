import json
import sys
from dataclasses import fields
from memory_input import ProcessMemory
from shared.runtime_state import load_profile
from presentation.runtime_cli import parser_for, limits_from
from object_linking.object_context.models import ObjectLimits
from object_linking.object_context.recovery import recover_object_context
from presentation.renderers.object_context import render_text


def main(argv=None):
    parser = parser_for('Decode captured Go objects and execution-context references')
    for name in ('allgs', 'allspans', 'mheap'):
        parser.add_argument('--' + name + '-address', type=lambda s: int(s, 0))
    defaults = ObjectLimits()
    for f in fields(ObjectLimits):
        parser.add_argument('--' + f.name.replace('_', '-'), type=lambda s: int(s, 0), default=getattr(defaults, f.name))
    try:
        args = parser.parse_args(argv)
        profile = load_profile(args.profile)
        limits = limits_from(args)
        object_limits = ObjectLimits(**{f.name: getattr(args, f.name) for f in fields(ObjectLimits)})
        with ProcessMemory.open(args.core, args.manifest) as memory:
            result = recover_object_context(memory, args.moduledata_address, profile=profile,
                limits=limits, object_limits=object_limits, allgs_address=args.allgs_address,
                allspans_address=args.allspans_address, mheap_address=args.mheap_address,
                fallback=args.fallback_writable)
        print(json.dumps(result.to_dict(), ensure_ascii=True, indent=2, allow_nan=False)
              if args.format == 'json' else render_text(result))
        return 0 if result.complete else 2
    except (ValueError, OSError) as exc:
        print(json.dumps(dict(error=type(exc).__name__, message=str(exc))), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
