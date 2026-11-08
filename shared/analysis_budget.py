"""Stable reservations beneath the session's unchanged global work ceilings."""
from collections import Counter
from copy import deepcopy
from .analysis import AdvancedLimit

WEIGHTS={'application':2,'observed':1,'background':1}

class Allocations:
    def __init__(self,root,groups):
        if any(not isinstance(k,tuple) or len(k)!=2 or v not in WEIGHTS for k,v in groups.items()):
            raise ValueError('invalid advanced allocation groups')
        self.root=root;self.groups=dict(groups);self.counts=Counter(groups.values())
        self.stages={};self.accounts=[];self.events=[]
    def stage(self,name):
        if name not in ('ir','dataflow','calls','taint','machine','go','observations'):raise ValueError('unknown advanced stage')
        if name not in self.stages:self.stages[name]=Account(self,dict(stage=name))
        return self.stages[name]
    def stopped(self,account,kind,count,limit):
        reason=kind+'_limit'
        if reason not in account.stops:account.stops.append(reason)
        if reason not in self.root.stops:self.root.stops.append(reason)
        row=dict(scope=account.scope,kind=kind,used=account.used.get(kind,0),requested=count,limit=limit)
        if row not in self.events:self.events.append(row)
        raise AdvancedLimit(reason)
    def summary(self):
        return deepcopy(dict(policy='protected_cohorts_and_function_caps',groups=[dict(identity=list(k),cohort=v) for k,v in self.groups.items()],
            weights=WEIGHTS,per_function_divisor='min(cohort_size, 8)',shared_go_index_fraction='1/10',
            expression_stage_split='IR 1/2; dataflow/calls 1/2; global ceiling still shared',
            accounts=[dict(scope=a.scope,used=dict(a.used),limits={k:a.cap(k) for k in a.used},stops=list(a.stops)) for a in self.accounts if a.used or a.stops],stops=list(self.events)))

class Account:
    allocated=True
    def __init__(self,owner,scope,parent=None):
        self.owner=owner;self.scope=scope;self.parent=parent;self.limits=owner.root.limits
        self.used={};self.stops=[];self.children={};owner.accounts.append(self)
    def stage(self,name):return self.owner.stage(name)
    def for_function(self,identity):
        key=tuple(identity)
        if key not in self.owner.groups:raise ValueError('unknown allocated function')
        stage=self.owner.stage(self.scope['stage']);cohort=self.owner.groups[key]
        if cohort not in stage.children:
            stage.children[cohort]=Account(self.owner,dict(stage=stage.scope['stage'],cohort=cohort),stage)
        group=stage.children[cohort]
        if key not in group.children:
            group.children[key]=Account(self.owner,dict(group.scope,identity=list(key)),group)
        return group.children[key]
    def cap(self,kind):
        total=getattr(self.limits,'max_'+kind)
        if kind=='expression_nodes' and self.scope['stage'] in ('ir','dataflow','calls'):
            total=total//2 if self.scope['stage']=='ir' else total-total//2
        if 'cohort' not in self.scope:return total
        if self.scope['stage']=='go' and kind=='go_nodes':total-=total//10
        cohort=self.scope['cohort'];weight=sum(WEIGHTS[c] for c in self.owner.counts)
        # Fixed reservations: unused pools are deliberately not borrowed mid-run.
        total=total*WEIGHTS[cohort]//weight
        if 'identity' in self.scope:total//=min(self.owner.counts[cohort],8)
        return total
    def take(self,kind,count=1):
        if type(count) is not int or count<0:raise ValueError('invalid work count')
        if self.parent is None:
            if '_shared' not in self.children:
                self.children['_shared']=SharedAccount(self.owner,dict(self.scope,shared=True),self)
            return self.children['_shared'].take(kind,count)
        chain=[];node=self
        while node is not None:
            chain.append(node);limit=node.cap(kind)
            if node.used.get(kind,0)+count>limit:self.owner.stopped(node,kind,count,limit)
            node=node.parent
        self.owner.root.take(kind,count)
        for node in chain:node.used[kind]=node.used.get(kind,0)+count

class SharedAccount(Account):
    def cap(self,kind):
        total=super().cap(kind)
        return total//10 if self.scope['stage']=='go' and kind=='go_nodes' else total
