"""Optional diagnostic view with exactly the same lines as the readable code."""
import json


def _comment(text):
    # JSON escapes control bytes; the remaining Unicode line separators must
    # also stay literal so annotation text cannot move a source-map line.
    return json.dumps(text, ensure_ascii=False)[1:-1].translate({
        0x85: r'\u0085', 0x2028: r'\u2028', 0x2029: r'\u2029'})


def annotated_text(text, line_map):
    lines = text.splitlines()
    for row in line_map:
        notes = row.get('annotations', [])
        if not notes:
            continue
        number = row['line']
        if not 1 <= number <= len(lines):
            raise ValueError('annotation outside recovered code')
        lines[number - 1] += ' // ' + '; '.join(_comment(note) for note in notes)
    return '\n'.join(lines)
