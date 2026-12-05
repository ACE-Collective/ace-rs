#!/usr/bin/env python3
"""Prints the tables of docs/measurements/task-cost.md's *The recursive walks fenced (#36)* from run's
results file. Usage: table.py <results.txt>.

A cell is: rows read; shared buffers; execution ms, median (range), over every build and run after
each warm-up. Rows and buffers show a range only where they varied.
"""
import collections, statistics, sys

STATS = [(st, mode) for st in ('stale', 'fresh') for mode in ('custom', 'generic')]
WALKS = [('last_pending_below', '`last_pending_below`', ['base', 'new']),
         ('yara_rules_below', '`yara_rules_below`, no YARA result', ['base', 'fenced', 'new']),
         ('yara_rules_below with one', '`yara_rules_below`, one YARA result', ['base', 'new']),
         ('observables_below', '`observables_below`', ['base', 'new']),
         ('origins', '`takes::origins`', ['base', 'new']),
         ('carrying_email', '`carrying_email`, the email root', ['base', 'new', 'gate']),
         ('carrying_email no email', '`carrying_email`, the largest root, no email', ['base', 'new', 'gate']),
         ('yara_rules_below yara root', '`yara_rules_below`, the YARA root', ['base', 'fenced', 'new'])]
NAMES = {'base': 'base', 'new': 'the change', 'fenced': 'fenced, no check', 'gate': 'with the check'}


def spread(v):
    v = sorted(set(v))
    return f'{v[0]:,}' if len(v) == 1 else f'{v[0]:,} to {v[-1]:,}'


def cell(v):
    if not v:
        return '-'
    t = [x[2] for x in v]
    return (f'{spread([x[0] for x in v])}; {spread([x[1] for x in v])}; '
            f'{statistics.median(t):.2f} ({min(t):.2f}–{max(t):.2f})')


def main():
    d = collections.defaultdict(list)
    labels = []
    for line in open(sys.argv[1]):
        build, label, st, mode, stmt, ver, run, rows, buf, ex, plan, answer = line.strip().split('|')
        if label not in labels:
            labels.append(label)
        if run != '0':
            d[(label, stmt, st, mode, ver)].append((int(rows), int(buf), float(ex)))
    for label in labels:
        print(f'| *{label}* | Stale, custom | Stale, generic | Fresh, custom | Fresh, generic |')
        print('|---|---|---|---|---|')
        for stmt, name, vers in WALKS:
            for i, ver in enumerate(vers):
                cells = [cell(d[(label, stmt, st, mode, ver)]) for st, mode in STATS]
                n = len(d[(label, stmt, 'stale', 'custom', ver)])
                print(f"| {name + ', ' if i == 0 else ''}{NAMES[ver]} (n={n}) | " + ' | '.join(cells) + ' |')
        print()


main()
