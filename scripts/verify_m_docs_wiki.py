#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Offline documentation index and deterministic Wiki export contract."""
import re
from pathlib import Path
from urllib.parse import unquote, urlsplit

from export_wiki import LINK, ROOT, ROOT_DOCS, WIKI, convert, render, sources


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)



DEVELOPMENT_GROUPS = (
    'General development references', 'Numbered implementation milestones',
    'UX refinements', 'LIVE operational integration',
)


def development_order(label: str) -> tuple:
    """Natural milestone identifiers; duplicate IDs retain distinct titles."""
    match = re.match(r'^(M|UX|LIVE)([0-9][0-9.A-Z-]*) — ', label)
    if not match:
        return (0, (), label.casefold())
    family = {'M': 1, 'UX': 2, 'LIVE': 3}[match[1]]
    tokens = tuple((0, int(part)) if part.isdigit() else (1, part)
                   for part in re.findall(r'[0-9]+|[A-Z]+', match[2]))
    return (family, tokens, label.casefold())


def verify_development_order(index: str) -> None:
    section = index.split('## Development and implementation\n', 1)[1]
    section = section.split('\n## ', 1)[0]
    groups = []
    entries = []
    for line in section.splitlines():
        if line.startswith('### '):
            groups.append(line[4:])
        elif line.strip():
            match = LINK.fullmatch(line[2:]) if line.startswith('- ') else None
            require(match is not None, 'Unexpected development index entry: ' + line)
            label = match[1][1:-2]
            key = development_order(label)
            require(len(groups) == key[0] + 1, 'Misgrouped development entry: ' + label)
            entries.append((key, match[2]))
    require(tuple(groups) == DEVELOPMENT_GROUPS, 'Development index groups out of order')
    require({key[0] for key, _ in entries} == set(range(4)), 'Empty development index group')
    keys = [key for key, _ in entries]
    require(keys == sorted(keys), 'Development index is not in natural order')
    links = [link for _, link in entries]
    require(len(links) == len(set(links)), 'Duplicate development documentation link')


def verify_development_order_controls(index: str) -> None:
    verify_development_order(index)
    for first, second in (('M6.9', 'M6.10'), ('UX9', 'UX10'),
                          ('UX18-A', 'UX18-B'), ('LIVE6D.4.1', 'LIVE6D.4.2')):
        require(development_order(first + ' — example') < development_order(second + ' — example'),
                'Numeric milestone ordering regression')
    # Swapping two real links must fail; moving a milestone into general references must fail.
    lines = index.splitlines()
    first = next(i for i, line in enumerate(lines) if line.startswith('- [M1.1 — '))
    second = next(i for i, line in enumerate(lines) if line.startswith('- [M1.2 — '))
    general = next(i for i, line in enumerate(lines) if line.startswith('- [Benchmark Evidence Template]'))
    for left, right in ((first, second), (first, general)):
        candidate = lines.copy()
        candidate[left], candidate[right] = candidate[right], candidate[left]
        try:
            verify_development_order('\n'.join(candidate))
        except ValueError:
            pass
        else:
            raise ValueError('Misordered development index accepted')

def main() -> None:
    pages = sources(ROOT)
    expected = {p.resolve() for p in (ROOT / 'docs').rglob('*.md')}
    expected.update(ROOT / name for name in ROOT_DOCS)
    require(set(pages) == expected, 'Documentation missing from reviewed index')
    result = render()
    require(result == render(), 'Nondeterministic export')
    require(len(result) == len(pages) + 3, 'Unexpected page inventory')
    require({'Home.md', '_Sidebar.md', '_Footer.md'} <= result.keys(), 'Missing Wiki navigation')
    for name, body in result.items():
        require(body.startswith('<!--\nSPDX-FileCopyrightText:'), f'{name}: missing copyright')
        require('SPDX\x2dLicense-Identifier: CC-BY-SA-4.0' in body[:160], f'{name}: missing license')
        for match in LINK.finditer(body):
            target = match.group(2)
            if target.startswith(WIKI):
                page = unquote(urlsplit(target).path.split('/wiki/', 1)[1])
                require(page + '.md' in result, f'{name}: nonexistent Wiki page {page}')
    index = result['Documentation-Index.md']
    verify_development_order_controls((ROOT / 'docs/README.md').read_text(encoding='utf-8'))
    verify_development_order(index)
    for name in pages.values():
        if name != 'Documentation-Index':
            require(WIKI + name in index, f'Missing indexed page {name}')
    source = ROOT / 'docs/README.md'
    require(convert('[status](PROJECT_STATUS.md#available-today)', source, pages, ROOT)
            == f'[status]({WIKI}Project-Status#available-today)', 'Anchor lost')
    require(convert('```md\n[x](missing.md)\n```\n', source, pages, ROOT)
            == '```md\n[x](missing.md)\n```\n', 'Fenced example modified')
    for bad in ('[x](missing.md)', '[x](../../../etc/passwd)'):
        try:
            convert(bad, source, pages, ROOT)
        except ValueError:
            pass
        else:
            raise ValueError('Broken or escaping link accepted')
    require('local_acceptance_results' not in result.keys(), 'Local evidence exported')
    readme = (ROOT / 'README.md').read_text()
    for link in ('/wiki)', 'docs/README.md', 'docs/PROJECT_STATUS.md'):
        require(link in readme, f'Landing page missing {link}')
    print('Development index grouping and natural milestone ordering: PASS')
    print(f'Documentation index and Wiki export: PASS ({len(pages)} source documents, '
          f'{len(result)} generated Markdown files; offline only)')


if __name__ == '__main__':
    main()
