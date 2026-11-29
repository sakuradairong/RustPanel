#!/usr/bin/env python3
"""Check the route inventory against Rust's explicit scope/resource/route registrations.

No dependencies. Supports the literal registrations in src/api/route.rs; unfamiliar
registration syntax is rejected instead of silently omitted. Permission and side
-effect classifications are review evidence, not inferred authorization proofs.
"""
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]


def registered_routes():
    source = (ROOT / 'src/api/route.rs').read_text()
    # Ignore punctuation inside comments/strings when finding expression bounds.
    masked = re.sub(r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"',
                    lambda m: ' ' * len(m[0]), source)
    stack, pairs = [], {}
    for pos, char in enumerate(masked):
        if char == '(':
            stack.append(pos)
        elif char == ')':
            pairs[stack.pop()] = pos

    def expression_end(pos):
        return min((end for start, end in pairs.items() if start < pos < end), default=len(source))

    paths = []
    for match in re.finditer(r'web::(?:scope|resource)\(\s*"([^"\n]*)"', source):
        paths.append((match.start(), expression_end(match.start()), match[1]))
    for match in re.finditer(r'\.route\(\s*"([^"\n]*)"', source):
        opening = source.index('(', match.start())
        paths.append((match.start(), pairs[opening], match[1]))
    methods = list(re.finditer(r'web::(get|post|put|delete|patch|head|options)\(\)', source))
    handlers = list(re.finditer(r'\.to\(\s*v1::(\w+)::(\w+)\s*\)', source))
    assert len(handlers) == len(re.findall(r'\.to\(', source)), 'unrecognized handler registration'
    routes = []
    for handler in handlers:
        method = [m for m in methods if m.start() < handler.start()][-1][1].upper()
        path = ''.join(p for start, end, p in sorted(paths) if start < handler.start() < end)
        assert path.startswith('/api/v1/'), f'unrecognized path for {handler[0]}'
        routes.append((method, path, f'{handler[1]}::{handler[2]}'))
    assert len(set(routes)) == len(routes), 'duplicate registrations'
    return routes


def check():
    inventory = json.loads((ROOT / 'docs/runner-route-audit.json').read_text())
    fields = ['method', 'path', 'handler', 'permission', 'host_write', 'runner_mode', 'legacy_path', 'next_slice']
    classified = [tuple(route[field] for field in fields) for route in inventory]
    rows = []
    for line in (ROOT / 'docs/runner-route-audit.md').read_text().splitlines():
        if re.match(r'\| (GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS) \|', line):
            cells = [part.strip().strip('`') for part in line.strip('|').split('|')]
            assert len(cells) == 8, f'expected 8 audit columns: {line}'
            assert all(cells), f'incomplete classification: {line}'
            rows.append(tuple(cells))
    expected = set(registered_routes())
    assert len(rows) == len(set(rows)), 'duplicate audit rows'
    assert set(rows) == set(classified), 'Markdown/JSON classifications differ'
    actual = {row[:3] for row in rows}
    missing, extra = expected - actual, actual - expected
    if missing or extra:
        raise AssertionError(f'missing={sorted(missing)}; extra={sorted(extra)}')
    print(f'route audit: {len(rows)}/{len(expected)} registrations match')


if __name__ == '__main__':
    if '--json' in sys.argv:
        print(json.dumps(registered_routes(), ensure_ascii=False, indent=2))
    else:
        check()
