"""Small, exclusive UTF-8 writes inside an already reserved run directory."""
import json
import re
from pathlib import Path

CATEGORIES = ('runtime', 'stdlib', 'external', 'application', 'unknown')


def safe_component(value):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,159}', value):
        raise ValueError('invalid result path component')
    return value


def function_id(identity):
    if (not isinstance(identity, (list, tuple)) or len(identity) != 2
            or any(type(x) is not int or not 0 <= x < 1 << 64 for x in identity)):
        raise ValueError('invalid module/function identity')
    return f'm{identity[0]:016x}_f{identity[1]}'


def function_name(name):
    # Names originate in untrusted target memory; exact spelling stays in metadata.
    return re.sub(r'[^A-Za-z0-9_.-]', '_', name or 'unnamed').strip('.')[:72] or 'unnamed'


def json_file(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf-8') as stream:
        json.dump(data, stream, ensure_ascii=False, allow_nan=False, indent=2)
        stream.write('\n')


def text_file(path, text):
    with Path(path).open('x', encoding='utf-8') as stream:
        stream.write(text)
        if not text.endswith('\n'):
            stream.write('\n')
