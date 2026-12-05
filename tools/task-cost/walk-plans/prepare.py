#!/usr/bin/env python3
"""Prints PREPARE statements for the five recursive walks' SQL at a base commit (base_*) and in the
working tree (new_*), for measure.sql. Usage: prepare.py <base rev>.

Two more variants come from the working tree's SQL: fenced_yara, yara_rules_below without its check
that the root has a YARA result (the change as round 95 of its review had it), and gate_email,
carrying_email with that check added, which #36 measured and didn't keep.
"""
import pathlib, subprocess, sys

REPO = pathlib.Path(__file__).resolve().parents[3]
WALKS = [('crates/ace-core/src/tree.rs', 'last_pending_below', 'lpb', 'uuid, bigint, text[], text'),
         ('crates/ace-core/src/tree.rs', 'yara_rules_below', 'yara', 'uuid, bigint, text'),
         ('crates/ace-core/src/tree.rs', 'observables_below', 'obs', 'uuid, bigint, text[]'),
         ('crates/ace-core/src/tree.rs', 'carrying_email', 'email', 'uuid, bigint, text'),
         ('crates/ace-core/src/takes.rs', 'origins', 'origins', 'uuid, text[]')]
CHECK = ("WHERE EXISTS (SELECT FROM analysis.results y\n"
         "                             WHERE y.root_id = $1 AND y.analysis_type = $3)")


def first_raw(text, name):
    """The first raw string literal (the query) in the function `name`."""
    for sig in ('pub async fn ' + name + '(', 'pub async fn ' + name + '<'):
        if sig in text:
            a = text.index('r#"', text.index(sig))
            return text[a + 3:text.index('"#', a)]
    sys.exit(f'no function {name}')


def main():
    if len(sys.argv) != 2:
        sys.exit('usage: prepare.py <base rev>')
    base, now = {}, {}
    for path, *_ in WALKS:
        base[path] = subprocess.run(['git', '-C', REPO, 'show', f'{sys.argv[1]}:{path}'],
                                    capture_output=True, text=True, check=True).stdout
        now[path] = (REPO / path).read_text()
    for path, name, short, types in WALKS:
        print(f'PREPARE base_{short}({types}) AS {first_raw(base[path], name)};')
        print(f'PREPARE new_{short}({types}) AS {first_raw(now[path], name)};')
    tree = now['crates/ace-core/src/tree.rs']
    yara = first_raw(tree, 'yara_rules_below')
    if CHECK not in yara:
        sys.exit("yara_rules_below's check isn't in the working tree's form; update CHECK")
    print(f'PREPARE fenced_yara(uuid, bigint, text) AS {yara.replace(CHECK, "")};')
    email = first_raw(tree, 'carrying_email')
    gated = email.replace("SELECT $2::bigint\n", "SELECT $2::bigint\n               " + CHECK + "\n", 1)
    if gated == email:
        sys.exit("carrying_email's anchor isn't in the working tree's form")
    print(f'PREPARE gate_email(uuid, bigint, text) AS {gated};')


main()
