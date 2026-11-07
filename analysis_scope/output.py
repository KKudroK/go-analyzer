"""Human-readable selection with explicit ownership and depth."""
from collections import Counter


def write_text(report,stream):
    counts=Counter(r.category for r in report.classifications)
    print('함수 소속: '+', '.join(f'{k}={v}' for k,v in sorted(counts.items())),file=stream)
    print(f'전체={len(report.catalog.entries)} 선택={len(report.selection.selected)} complete={report.complete}',file=stream)
    for row in report.selection.selected.values():
        pc=row.get('entry_pc');address='?' if pc is None else f'0x{pc:x}'
        print(f"{row['category']} depth={row['depth']} {address} {row.get('name') or '<이름 미복원>'}"
              f" {'[uncertain]' if row.get('uncertain') else ''}".rstrip(),file=stream)
    if report.selection.unmatched:print(f'미일치 조건: {report.selection.unmatched}',file=stream)
    if report.selection.issues:print(f'issues: {report.selection.issues}',file=stream)
