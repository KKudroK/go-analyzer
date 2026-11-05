"""Associate one process with its ELF and validate the PodDump coverage ledger."""
import json
from dataclasses import dataclass
from pathlib import Path

from .elf import ADDRESS_LIMIT, METADATA_LIMIT, require
from .errors import InputFormatError
from .models import MemoryGap, MemoryMapping


def integer(value, field, minimum=0, maximum=ADDRESS_LIMIT):
    require(type(value) is int and minimum <= value <= maximum, f'invalid {field}')
    return value


def boolean(value, field):
    require(type(value) is bool, f'invalid {field}')
    return value


def text(value, field):
    require(isinstance(value, str), f'invalid {field}')
    return value


def array(value, field):
    require(isinstance(value, list), f'invalid {field}')
    return value


def obj(value, field):
    require(isinstance(value, dict), f'invalid {field}')
    return value


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f'duplicate manifest key: {key}')
        result[key] = value
    return result


def reject_constant(value):
    raise InputFormatError(f'invalid JSON constant: {value}')


@dataclass(frozen=True)
class ManifestData:
    pid: int
    starttime: int
    process_status: str
    capture_complete: bool
    mappings: tuple[MemoryMapping, ...]
    read_errors: tuple[MemoryGap, ...]
    warnings: tuple[str, ...]


def load_manifest(path, core):
    with Path(path).open('rb') as stream:
        data = stream.read(METADATA_LIMIT + 1)
    require(len(data) <= METADATA_LIMIT, 'manifest exceeds metadata limit')
    try:
        root = json.loads(data, object_pairs_hook=unique_object, parse_constant=reject_constant)
        return _validate(obj(root, 'manifest'), core)
    except (KeyError, TypeError, UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise InputFormatError(f'invalid/incomplete manifest: {exc}') from exc


def _validate(root, core):
    require(type(root['schema']) is int and root['schema'] == 2 and root['tool'] == 'PodDump',
            'expected PodDump manifest schema 2')
    processes = array(root['processes'], 'processes')
    matches = []
    for process in processes:
        obj(process, 'process')
        if core.path.name in (process.get('file'), process.get('partial_file')):
            matches.append(process)
    require(len(matches) == 1, 'core filename must match exactly one manifest process')
    process = matches[0]
    identity = obj(process['identity'], 'identity')
    pid = integer(identity['pid'], 'PID', 1, (1 << 31) - 1)
    starttime = integer(identity['starttime'], 'starttime', maximum=ADDRESS_LIMIT - 1)
    expected_name = f'{pid}_{starttime}.core'
    require(core.path.name in (expected_name, expected_name + '.partial'),
            'core filename disagrees with manifest PID/starttime')
    require(core.pid == pid, 'NT_PRPSINFO PID disagrees with manifest')
    details = obj(process['details'], 'details')
    tids = [integer(tid, 'TID', 1, (1 << 31) - 1) for tid in array(details['tids'], 'tids')]
    require(len(set(tids)) == len(tids) and set(tids) == {t.tid for t in core.threads},
            'NT_PRSTATUS thread census disagrees with manifest')
    require(pid in tids, 'process leader missing from thread census')
    mappings = []
    for raw in array(details['ranges'], 'ranges'):
        raw = obj(raw, 'mapping')
        start = integer(raw['start'], 'mapping start', maximum=ADDRESS_LIMIT - 1)
        end = integer(raw['end'], 'mapping end', 1)
        require(start < end and (not mappings or mappings[-1].end <= start),
                'invalid, unsorted, or overlapping manifest mappings')
        mappings.append(MemoryMapping(
            start, end, integer(raw['flags'], 'mapping flags', maximum=7),
            text(raw['path'], 'mapping path'), boolean(raw['selected'], 'selected'),
            boolean(raw['is_shared'], 'is_shared'), boolean(raw['is_file_backed'], 'is_file_backed'),
            text(raw['reason'], 'mapping reason')))
    coverage = obj(details['coverage'], 'coverage')
    complete = boolean(coverage['complete'], 'coverage complete')
    runs = []
    occupied = []
    for run in array(coverage['captured_runs'], 'captured_runs'):
        start, end, mapping = _ledger_range(run, mappings)
        offset = integer(run['file_offset'], 'captured file offset', maximum=ADDRESS_LIMIT - 1)
        flags = integer(run['flags'], 'captured flags', maximum=7)
        require(flags == mapping.flags, 'captured permissions disagree with mapping')
        runs.append((start, end, offset, flags))
        occupied.append((start, end))
    actual = [(r.start, r.end, r.file_offset, r.flags) for r in core.loads]
    require(sorted(runs) == actual, 'manifest captured_runs disagree with PT_LOAD')
    errors = []
    for raw in array(coverage['read_errors'], 'read_errors'):
        start, end, _ = _ledger_range(raw, mappings)
        errno = raw.get('errno')
        if errno is not None:
            integer(errno, 'read errno', maximum=(1 << 31) - 1)
        errors.append(MemoryGap(start, end, text(raw['kind'], 'read error kind'), errno))
        occupied.append((start, end))
    occupied.sort()
    require(all(a[1] <= b[0] for a, b in zip(occupied, occupied[1:])),
            'captured/error ranges overlap')
    total = sum(m.end - m.start for m in mappings)
    requested = sum(m.end - m.start for m in mappings if m.selected)
    captured = sum(r.end - r.start for r in core.loads)
    failed = sum(g.end - g.start for g in errors)
    expected = dict(total_mapped_bytes=total, requested_bytes=requested,
                    excluded_bytes=total - requested, captured_bytes=captured,
                    failed_bytes=failed, unattempted_bytes=requested - captured - failed)
    for key, value in expected.items():
        require(integer(coverage[key], key) == value, f'coverage {key} disagrees with ranges')
    require(complete == (captured == requested and failed == 0),
            'coverage complete flag disagrees with captured ranges')
    expected_files = sorted((m.start, m.end, m.path) for m in mappings if m.path.startswith('/'))
    actual_files = sorted((m.start, m.end, m.path) for m in core.file_mappings)
    require(actual_files == expected_files, 'NT_FILE mappings disagree with manifest')
    status = text(process['status'], 'process status')
    require(status != 'complete' or complete, 'complete process has incomplete capture')
    warnings = []
    if not complete:
        warnings.append('Selected process memory is incompletely captured; inspect read gaps.')
    if status != 'complete':
        warnings.append(f'Process manifest status: {status}')
    if root.get('status') != 'complete':
        warnings.append(f'Collection manifest status: {root.get("status", "unknown")}')
    return ManifestData(pid, starttime, status, complete, tuple(mappings),
                        tuple(sorted(errors, key=lambda g: g.start)), tuple(warnings))


def _ledger_range(raw, mappings):
    obj(raw, 'coverage range')
    start = integer(raw['start'], 'coverage start', maximum=ADDRESS_LIMIT - 1)
    end = integer(raw['end'], 'coverage end', 1)
    index = integer(raw['mapping_index'], 'mapping index', maximum=len(mappings) - 1)
    mapping = mappings[index]
    require(mapping.selected and mapping.start <= start < end <= mapping.end,
            'coverage range is not inside its selected mapping')
    return start, end, mapping
