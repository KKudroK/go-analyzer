"""Typed dependency edges: data, address, uncertain effects and call context."""
from collections import defaultdict
from reconstruction.instruction_ir.evaluate import mask

def node_key(identity,ident):return (*identity,ident)
def position(row):
    a=row.get('address')
    if a is not None:return (a['base'],a['offset'])
    if row.get('constant') is not None:return ('absolute',row['constant'])
    return None

def alias(a,b):
    if a is None or b is None:return None
    if a[0]!=b[0]:return None
    return a[1]==b[1]

class Graph:
    def __init__(self,reports,budget):
        self.budget=budget;self.nodes={};self.edges=defaultdict(list);self.reverse=defaultdict(list);self.serial=0
        for key,df in reports.items():
            for ident,row in df.values.items():self.nodes[node_key(key,ident)]=dict(row,identity=key,analysis_valid=df.status.convergence is True)
    def virtual(self,identity,pc,kind,*,width=0,operands=(),detail=None,address=None,constant=None):
        self.budget.take('taint_steps');key=node_key(identity,'policy_'+str(self.serial));self.serial+=1
        self.nodes[key]=dict(id=key[2],identity=identity,pc=pc,kind=kind,width=width,operands=list(operands),dependencies=list(operands),
            constant=constant,address=None if address is None else dict(base=address[0],offset=address[1]),detail=detail or {},evidence=None,analysis_valid=True)
        return key
    def edge(self,source,target,mode='same',uncertain=False,kind='data_dependency',action=None):
        if source not in self.nodes or target not in self.nodes:return
        self.budget.take('taint_steps')
        edge=(target,mode,uncertain,kind,action);self.edges[source].append(edge);self.reverse[target].append((source,uncertain,action))
    def build(self):
        for key,row in list(self.nodes.items()):
            self.budget.take('taint_steps');identity=key[:2];ids=row.get('operands',row.get('dependencies',[]));args=[node_key(identity,i) for i in ids];kind=row['kind'];detail=row.get('detail') or {}
            if row.get('policy_call_return'):continue
            if kind in ('entry','entry_memory','const','policy_address','policy_source'):continue
            if kind=='load':
                if args:self.edge(args[0],key,'address',kind='load_address')
                cells=detail.get('load_cells',[])
                for value in cells:
                    if value:self.edge(node_key(identity,value),key,uncertain=not row['analysis_valid'],kind='load_content')
                if len(cells)!=row['width']//8 or not all(cells):
                    if len(args)>1:self.edge(args[1],key,uncertain=True,kind='unknown_memory_content')
                continue
            if kind=='memory_write':
                if args:self.edge(args[0],key,kind='memory_epoch')
                if len(args)>1:self.edge(args[1],key,'address',kind='store_address')
                if len(args)>2:self.edge(args[2],key,uncertain=not row['analysis_valid'],kind='store_content')
                continue
            if kind in ('xor','sub','eq','ult','slt') and len(args)==2 and args[0]==args[1]:continue
            if kind=='and' and any(self.nodes.get(a,{}).get('constant')==0 for a in args):continue
            if kind=='or' and any(self.nodes.get(a,{}).get('constant')==mask(row['width']) for a in args):continue
            if kind=='ite' and args:
                condition=self.nodes.get(args[0],{}).get('constant')
                args=args[1:2] if condition==1 else args[2:3] if condition==0 else args[1:]
            uncertain=kind.startswith('unknown') or kind=='clobber' or not row['analysis_valid']
            for a in args:self.edge(a,key,uncertain=uncertain,kind='unknown_effect' if uncertain else kind)
    def unknown_ancestor(self,keys,*,stops=()):
        # Reverse a matched call path: returns push, argument edges pop.
        pending=[(key,()) for key in keys];seen=set()
        while pending:
            key,context=pending.pop();tag=(key,context)
            if tag in seen or key in stops:continue
            seen.add(tag);self.budget.take('taint_steps');row=self.nodes[key]
            if row['kind'].startswith('unknown') or row['kind']=='clobber' or not row['analysis_valid']:return True
            for source,weak,action in self.reverse[key]:
                next_context=context
                if action:
                    direction,site=action
                    if direction=='return':
                        if len(context)>=self.budget.limits.max_taint_call_depth:return True
                        next_context=context+(site,)
                    elif context:
                        if context[-1]!=site:continue
                        next_context=context[:-1]
                pending.append((source,next_context))
        return False
    def reaches_memory(self,identity,current,origin,byte,*,clears=()):
        """Whether an initial byte may survive to this epoch; proven writes kill it."""
        pending=[(current,False)];seen=set();found=[]
        while pending:
            ident,uncertain=pending.pop();tag=(ident,uncertain)
            if tag in seen:continue
            seen.add(tag);self.budget.take('taint_steps')
            if ident==origin:found.append(uncertain);continue
            row=self.nodes.get(node_key(identity,ident))
            if row is None:continue
            if any(ident==epoch and base==byte[0] and off<=byte[1]<off+size for epoch,base,off,size in clears):continue
            args=row.get('operands',[]);kind=row['kind']
            if kind=='memory_write' and len(args)>=3:
                address=position(self.nodes[node_key(identity,args[1])]);width=(row.get('detail') or {}).get('write_width',self.nodes[node_key(identity,args[2])]['width'])//8
                if address and address[0]==byte[0] and address[1]<=byte[1]<address[1]+width:continue
                pending.append((args[0],uncertain or address is None or address[0]!=byte[0]))
            elif kind in ('phi','memory_checkpoint'):pending.extend((a,uncertain) for a in args)
            elif kind.startswith('unknown') or kind in ('unknown_effect','clobber'):
                pending.extend((a,True) for a in args)
        return None if not found else all(found)
    def memory_source(self,binding,root,*,clears=()):
        base,offset,size,epoch=binding.memory;identity=binding.identity
        for key,row in list(self.nodes.items()):
            self.budget.take('taint_steps')
            if key[:2]!=identity or row['kind']!='load':continue
            args=row.get('operands',[])
            if len(args)<2:continue
            address=position(self.nodes[node_key(identity,args[0])]);cells=(row.get('detail') or {}).get('load_cells',[])
            for i in range(row['width']//8):
                exact=address is not None and address[0]==base
                if exact and not offset<=address[1]+i<offset+size:continue
                # An unknown alias may read any surviving byte, not just byte zero.
                targets=(address[1]+i,) if exact else range(offset,offset+size)
                reached=False
                for at in targets:
                    self.budget.take('taint_steps')
                    reach=self.reaches_memory(identity,args[1],epoch,(base,at),clears=clears)
                    if reach is not None:
                        self.edge(root,key,uncertain=reach or not exact,kind='policy_payload_content');reached=True;break
                if reached:break
