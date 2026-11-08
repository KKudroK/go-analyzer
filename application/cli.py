"""Default command: analyze discovered functions and save categorized results."""
import json
import sys
from pathlib import Path
from presentation.runtime_cli import ArgumentParser
from .pipeline import analyze_dump


def main(argv=None):
    parser=ArgumentParser(description='Analyze a PodDump core and save categorized function and artifact results')
    parser.add_argument('--core',required=True)
    parser.add_argument('--manifest',required=True)
    parser.add_argument('--profile',default='go1.26.0-linux-amd64')
    parser.add_argument('--output',default='result',help='result root directory (default: result)')
    try:
        args=parser.parse_args(argv)
        path=analyze_dump(args.core,args.manifest,profile=args.profile,output_root=args.output)
        summary=json.loads((path/'summary.json').read_text(encoding='utf-8'))
        print(json.dumps(dict(result_directory=str(path.resolve()),complete=summary['complete'],functions=summary['functions']),ensure_ascii=False))
        return 0 if summary['complete'] else 2
    except (ValueError,OSError) as exc:
        print(json.dumps(dict(error=type(exc).__name__,message=str(exc)),ensure_ascii=False),file=sys.stderr)
        return 1
