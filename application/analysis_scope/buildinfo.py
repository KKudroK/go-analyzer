"""Read captured linker build-info blobs, keeping image association explicit."""
from memory_input import MemoryReadError
from shared.runtime_state import BudgetExceeded
from shared.runtime_state.reader import BudgetMemory
from shared.runtime_state.profiles import SUPPORTED_GO_VERSIONS,supports_go_version
from .models import BuildInfoReport,ScopeLimitExceeded
from .buildinfo_text import parse_modinfo

MAGIC=b'\xff Go buildinf:'
START=bytes.fromhex('3077af0c9274080241e1c107e6d618e6')
END=bytes.fromhex('f932433186182072008242104116d8f2')


def decode_blob(memory,address,*,scope_budget):
    header=memory.read(address,32)
    if address%16 or header[:14]!=MAGIC:raise ValueError('invalid_buildinfo_magic_alignment')
    if header[14]!=8 or header[15]!=2:
        return dict(status='unsupported',reason='unsupported_buildinfo_header',pointer_size=header[14],flags=header[15])
    cursor=address+32;limit=scope_budget.limits.max_buildinfo_blob_bytes
    def read(size):
        nonlocal cursor
        if size<0 or cursor+size-address>limit:raise ScopeLimitExceeded('buildinfo_blob_bytes_limit')
        data=memory.read(cursor,size);cursor+=size;return data
    def string():
        value=0
        for shift in range(0,70,7):
            byte=read(1)[0]
            if shift==63 and byte>1:raise ValueError('buildinfo_varint_overflow')
            value|=(byte&127)<<shift
            if byte<128:return read(value)
        raise ValueError('buildinfo_varint_unterminated')
    version=string().decode('utf-8');framed=string()
    if not version or len(version)>128 or not version.startswith(('go','devel ')):
        raise ValueError('invalid_go_version')
    if not framed.startswith(START) or not framed.endswith(END) or len(framed)<33 or framed[-17]!=10:
        raise ValueError('invalid_module_framing')
    info=parse_modinfo(framed[16:-16].decode('utf-8'),scope_budget)
    provenance=memory.read_partial(address,cursor-address)
    if not provenance.complete:raise MemoryReadError(provenance)
    return dict(status='valid',go_version=version,size=cursor-address,pointer_size=8,flags=2,
                provenance=provenance.to_dict(),**info)


def recover_build_info(memory,*,image_evidence,runtime_budget,scope_budget,supported_version=None):
    # An explicit caller restriction can narrow the verified family, never widen it.
    if supported_version is not None and not supports_go_version(supported_version):
        raise ValueError('unsupported Go version restriction: '+str(supported_version))
    versions=SUPPORTED_GO_VERSIONS if supported_version is None else (supported_version,)
    result=BuildInfoReport(supported_versions=list(versions));wrapped=BudgetMemory(memory,runtime_budget)
    # Image-backed ranges first. Remaining captured intervals are a bounded,
    # untrusted fallback; a blob there cannot become main-image module evidence.
    intervals=[]
    for r in memory.captured_ranges:
        cuts={r.start,r.end}
        for image in image_evidence:
            for part in image['ranges']:
                if part['start']<r.end and r.start<part['end']:
                    cuts.update((max(r.start,part['start']),min(r.end,part['end'])))
        points=sorted(cuts)
        for a,b in zip(points,points[1:]):
            matched=any(part['start']<=a<b<=part['end'] for image in image_evidence for part in image['ranges'])
            intervals.append((not matched,a,b))
    hits=set();tail=b'';previous=None
    try:
        for _,lo,hi in sorted(intervals):
            for cursor in range(lo,hi,1024*1024):
                n=min(1024*1024,hi-cursor)
                scope_budget.take('buildinfo_scan_bytes',n);runtime_budget.take('scan_bytes',n)
                raw=wrapped.read(cursor,n)
                if previous!=cursor:tail=b''
                data=tail+raw;base=cursor-len(tail);offset=0
                while (pos:=data.find(MAGIC,offset))>=0:
                    address=base+pos;offset=pos+1
                    if address%16 or address in hits:continue
                    scope_budget.take('buildinfo_candidates');hits.add(address)
                tail=data[-13:];previous=cursor+n
        result.scan_complete=True
    except (BudgetExceeded,ScopeLimitExceeded) as exc:result.issues.append(str(exc))
    for address in sorted(hits):
        mapping=memory.find_mapping(address)
        modules=sorted({image['module_address'] for image in image_evidence
            if mapping and mapping.is_file_backed and mapping.flags&3==2 and image['path']==mapping.path
            and any(r['start']<=address<r['end'] for r in image['ranges'])})
        candidate=dict(address=address,modules=modules,association='image_path_and_range' if modules else 'unresolved')
        try:candidate.update(decode_blob(wrapped,address,scope_budget=scope_budget))
        except MemoryReadError as exc:candidate.update(status='unavailable',reason='missing_buildinfo_bytes',read=exc.result.to_dict())
        except (ScopeLimitExceeded,BudgetExceeded) as exc:
            candidate.update(status='partial',reason=str(exc));result.issues.append(str(exc))
        except (ValueError,UnicodeError) as exc:candidate.update(status='invalid',reason=str(exc))
        if candidate.get('status')=='valid':
            end=address+candidate['size']
            def covers(image):
                cursor=address
                ranges=[dict(start=max(part['start'],m.start),end=min(part['end'],m.end))
                    for part in image['ranges'] for m in memory.mappings
                    if m.is_file_backed and m.path==image['path'] and m.flags&3==2
                    and max(part['start'],m.start)<min(part['end'],m.end)]
                for part in sorted(ranges,key=lambda r:r['start']):
                    if part['start']>cursor:break
                    if part['end']>cursor:cursor=part['end']
                    if cursor>=end:return True
                return False
            candidate['modules']=[module for module in modules if any(
                image['module_address']==module and covers(image) for image in image_evidence)]
            candidate['association']='image_path_and_range' if candidate['modules'] else 'unresolved'
            candidate['association_basis']='writable_non_executable_image_mapping_and_full_extent' if candidate['modules'] else None
        result.candidates.append(candidate)
    for module in sorted({m for c in result.candidates for m in c['modules']}):
        valid=[c for c in result.candidates if c['status']=='valid' and module in c['modules']]
        if len(valid)>1:result.ambiguous_modules.append(module)
        if any(c['go_version'] not in versions for c in valid):result.version_conflicts.append(module)
    return result
