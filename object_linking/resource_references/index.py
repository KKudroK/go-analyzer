"""Typed graph navigation with explicit missing values and original-read links.

No address is reread, padded, or interpreted using guessed structure offsets.
Completion describes the supplied recovered views, never an OS resource census.
"""
from collections import defaultdict
import json


class ViewIndex:
    def __init__(self, artifact, type_reports=(), *, max_steps=200000, max_records=10000):
        if not 1 <= max_steps <= 2000000 or not 1 <= max_records <= 100000:
            raise ValueError('semantic budget outside bounds')
        self.artifact = artifact or {}
        self.status = self.artifact.get('status', 'unavailable')
        self.issues = []
        self.max_steps, self.max_records, self.steps = max_steps, max_records, 0
        self.views, self.positions, self.types = {}, {}, {}
        self.names = defaultdict(list)
        self.edges = defaultdict(list)
        self.path_edges = defaultdict(list)
        self.reference_edges = defaultdict(list)
        records = self.artifact.get('records') or {}
        for i, view in enumerate(records.get('views', ())):
            if i >= 20000:
                self.issues.append('semantic_view_limit');break
            key = view['id']
            if key in self.views:
                self.views[key] = None;self.issues.append('duplicate_view');continue
            self.views[key] = view
            self.positions[key] = i
            self.names[view.get('type_name')].append(key)
        for i, edge in enumerate(records.get('edges', ())):
            if i >= 100000:
                self.issues.append('semantic_edge_limit');break
            self.edges[edge['source']].append((i, edge))
            self.path_edges[(edge['source'],edge.get('path'))].append((i,edge))
            if edge.get('relationship') in ('pointer','interface_value'):
                self.reference_edges[edge['source']].append((i,edge))
        for report in type_reports:
            for typ in report.get('records', ()):
                addr = typ['address']
                if addr in self.types and self.types[addr] != typ:
                    self.types[addr] = None
                else:
                    self.types[addr] = typ

    def take(self):
        self.steps += 1
        if self.steps > self.max_steps:
            if 'semantic_step_limit' not in self.issues:self.issues.append('semantic_step_limit')
            return False
        return True

    def matches(self, view, name, package):
        if not view or view.get('kind') != 'struct' or view.get('status') == 'invalid' or view.get('type_name') != name:
            return False
        typ = self.types.get(view['view']['type_address'])
        if typ and typ.get('base_status') != 'valid':return False
        actual = (typ or {}).get('details', {}).get('package_path')
        return not actual or actual == package

    def named(self, name, package):
        for key in self.names.get(name,()):
            if not self.take():break
            view=self.views.get(key)
            if self.matches(view, name, package):yield view

    def package_confirmed(self, view, package):
        typ=self.types.get(view['view']['type_address']) or {}
        return typ.get('base_status')=='valid' and typ.get('details',{}).get('package_path')==package

    def refs(self, ids):
        return [dict(file='objects.json', pointer='/records/views/'+str(self.positions[k]), view_id=k)
                for k in dict.fromkeys(ids) if k in self.positions]

    def combined_refs(self, ids, observations):
        refs=self.refs(ids)+[r for row in observations for r in row.get('evidence_refs',[])]
        return list({(r['file'],r['pointer']):r for r in refs}.values())

    def locate(self, root, path=(), *, trace=None):
        current = self.views.get(root);trail = [];seen = set();parts = list(path)
        for _ in range(64):
            if not self.take():return None, trail, 'semantic_step_limit'
            if not current or current.get('status') == 'invalid':return None, trail, 'missing_or_invalid_view'
            key = current['id'];state = (key, len(parts))
            if state in seen:return None, trail, 'reference_cycle'
            seen.add(state);trail.append(key)
            if current.get('kind') in ('ptr', 'interface'):
                if (current.get('value') or {}).get('nil'):return None, trail, 'nil'
                choices = self.reference_edges[key]
            elif parts:
                part = parts.pop(0)
                choices = self.path_edges[(key,part)]
            else:
                return current, trail, None
            if len(choices) != 1:return None, trail, 'missing_or_ambiguous_field'
            ordinal,edge = choices[0]
            if trace is not None:trace.append((ordinal,edge))
            if edge.get('status') not in ('resolved', 'partial'):return None, trail, 'unresolved_reference'
            current = self.views.get(edge.get('target'))
        return None, trail, 'reference_depth_limit'

    def observe(self, root, path=(), *, kind=None, raw_string=False):
        trace=[]
        view, trail, reason = self.locate(root, path, trace=trace)
        row = dict(value=None, status='unavailable', source_views=trail, field_path=list(path),
                   evidence_refs=self.refs(trail)+[dict(file='objects.json',pointer='/records/edges/'+str(i)) for i,_ in trace], reason=reason)
        if reason:
            if reason == 'nil':row['status'] = 'nil'
            return row
        value = view.get('value')
        if kind and view.get('kind') not in kind:
            row['reason'] = 'field_kind_mismatch';return row
        if view.get('kind') == 'string' and not raw_string:value = value.get('text') if isinstance(value, dict) else None
        row.update(value=value, kind=view.get('kind'), view_id=view['id'], address=view['view']['address'],
                   status='valid' if all(self.views[k].get('status') == 'valid' for k in trail) and all(e.get('status')=='resolved' for _,e in trace) else 'partial')
        if view.get('kind') == 'string' and not raw_string and (not isinstance(value, str) or len(value) > 16384):
            row.update(value=None, status='unavailable', reason='missing_or_oversize_string')
        return row

    def integer(self, root, path, *, minimum=0, maximum=(1 << 31)-1):
        row = self.observe(root, path, kind=('int','int32','int64','uint','uint32','uint64','uintptr'))
        if row['status'] in ('valid', 'partial') and (type(row['value']) is not int or not minimum <= row['value'] <= maximum):
            row.update(status='invalid', reason='integer_out_of_range')
        return row

    def text(self, root, path):
        return self.observe(root, path, kind=('string',))

    def sequence(self, root, path=(), *, bytes_only=False, limit=1024):
        head = self.observe(root, path, kind=('slice','array'))
        if head['status'] not in ('valid','partial'):return head
        view = self.views[head['view_id']];length = (view.get('value') or {}).get('length')
        if type(length) is not int or length < 0:
            head.update(value=None,status='invalid',reason='invalid_sequence_length');return head
        vals=[];sources=list(head['source_views']);observations=[dict(head)];complete=length <= limit
        for i in range(min(length, limit)):
            row = self.observe(view['id'], (f'[{i}]',), kind=('uint8',) if bytes_only else ('string',))
            sources.extend(row['source_views'])
            observations.append(row)
            if row['status'] != 'valid':complete=False
            val = row['value'] if row['status'] in ('valid','partial') else None
            if bytes_only and (type(val) is not int or not 0 <= val <= 255):val=None;complete=False
            vals.append(val)
        head.update(value=vals,length=length,source_views=list(dict.fromkeys(sources)),evidence_refs=self.combined_refs(sources,observations),
                    status='valid' if complete and head['status']=='valid' else 'partial',
                    reason=None if complete else 'sequence_partial_or_limited')
        return head

    def record(self, kind, view, fields, *, package=None, **extra):
        typ = self.types.get(view['view']['type_address']) or {}
        confirmed = package is None or typ.get('details', {}).get('package_path') == package
        issues = [] if confirmed else ['package_identity_unconfirmed']
        status = 'valid' if confirmed and view.get('status')=='valid' and all(
            f.get('status') in ('valid','nil') for f in fields.values()) else 'partial'
        return dict(id=kind+':'+view['id'],kind=kind,status=status,source_views=[view['id']],
            virtual_address=view['view']['address'],type_name=view.get('type_name'),fields=fields,
            evidence_refs=self.refs([view['id']]),issues=issues,kernel_verified=False,
            execution_proven=False,**extra)

    def report(self, records, *, scope):
        limited=len(records)>self.max_records
        issues=list(self.issues)
        if limited:issues.append('semantic_record_limit')
        kept=[];size=0
        for row in records[:self.max_records]:
            amount=len(json.dumps(row,ensure_ascii=True).encode())*2
            if size+amount>16*1024*1024:
                issues.append('semantic_output_bytes_limit');break
            size+=amount;kept.append(row)
        if self.status != 'complete':issues.append('upstream_objects_'+self.status)
        status='complete' if not issues and all(r['status']=='valid' for r in records) else 'partial'
        if self.status=='unavailable' and not records:status='unavailable'
        return dict(status=status,records=kept,issues=issues,scope=scope,
                    census_complete=False,usage=dict(steps=self.steps,max_steps=self.max_steps,max_records=self.max_records))
