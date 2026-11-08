"""Query an exported reference graph. This command does not reopen the core."""
import argparse,json,sys
from pathlib import Path
from object_linking.reference_paths import query_paths


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('result',help='result run directory or reference_graph.json')
    parser.add_argument('--from',dest='source',required=True,help='node ID or memory address (0x...)')
    parser.add_argument('--to',dest='target',required=True,help='node ID or memory address (0x...)')
    parser.add_argument('--reverse',action='store_true',help='follow incoming reference edges')
    parser.add_argument('--max-depth',type=int,default=16)
    parser.add_argument('--max-nodes',type=int,default=10000)
    parser.add_argument('--max-paths',type=int,default=100)
    parser.add_argument('--max-steps',type=int,default=100000)
    parser.add_argument('--format',choices=('json','text'),default='json')
    parser.add_argument('--output',type=Path)
    args=parser.parse_args(argv)
    try:
        path=Path(args.result)
        if path.is_dir():path=path/'artifacts/reference_graph.json'
        with path.open('rb') as f:raw=f.read(64*1024*1024+1)
        if len(raw)>64*1024*1024:raise ValueError('reference graph file exceeds 64 MiB')
        payload=json.loads(raw)
        if not isinstance(payload,dict):raise ValueError('reference graph must be a JSON object')
        graph=payload.get('records',payload)
        result=query_paths(graph,args.source,args.target,reverse=args.reverse,max_depth=args.max_depth,
            max_nodes=args.max_nodes,max_paths=args.max_paths,max_steps=args.max_steps)
        result['input_graph']=str(path.resolve())
        if args.format=='json':text=json.dumps(result,ensure_ascii=False,indent=2,allow_nan=False)+'\n'
        else:
            lines=[f"{result['status']} | search_complete={result['search_complete']} | graph_complete={result['graph_complete']}"]
            for i,p in enumerate(result['paths'],1):
                lines.append(f"{i}. [{p['confidence']}]")
                for j,node in enumerate(p['nodes']):
                    lines.append('  '+node['id']+' '+str(node.get('label','')))
                    if j<len(p['edges']):
                        edge=p['edges'][j];lines.append('    '+('<- ' if args.reverse else '-> ')+str(edge.get('path',''))+' ['+edge['confidence']+']')
            if result['issues']:lines.append('Limits: '+', '.join(result['issues']))
            lines.append('Recovered snapshot references only; no execution history.')
            text='\n'.join(lines)+'\n'
        if args.output:args.output.write_text(text,encoding='utf-8')
        else:sys.stdout.write(text)
        return 0 if result['search_complete'] else 2
    except (OSError,ValueError,TypeError,KeyError,RecursionError) as exc:
        print('reference path query failed: '+str(exc),file=sys.stderr);return 2


if __name__=='__main__':raise SystemExit(main())
