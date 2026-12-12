#!/usr/bin/env python3
"""Check text bound for public ace-rs against every site workspace's denylist.

    public_text.py [--root PATH] [--require REPO ...] [--file PATH ...]
    public_text.py [--root PATH] [--require REPO ...] --range A..B --repo PATH [--branch NAME]

Each site workspace listed in <ace-rs>/.site-workspaces commits .factory/public-denylist.toml,
the terms it knows to be site-specific or private:

    [[term]]
    text = "Example Corp"           # matched case-insensitively, whitespace-flexibly
    reason = "company name"

    [[term]]
    regex = '\\bcorp-[a-z]+\\d+\\b'   # a Python regex, case-insensitive; write \\s+, not a space
    reason = "internal hostnames"

The first form reads text from each --file, or from stdin. The second reads commit messages,
added/renamed file names, and added diff lines of A..B in --repo, plus --branch.

Prints JSON. Exit 0: nothing matched. Exit 1: something matched; each hit names the term's
reason and where it was, never the matched text, so the output itself can be pasted anywhere.
Exit 2: the check could not run, which counts as a failure: a site workspace in .site-workspaces
has no denylist, a repo named with --require has none, or a denylist is malformed. An ace-rs
checkout with no site workspace listed in .site-workspaces passes against no terms.

Standard library only; runs on the host with python3.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tomllib

DENYLIST = os.path.join(".factory", "public-denylist.toml")
SITE_WORKSPACES_FILE = ".site-workspaces"
GIT_TIMEOUT = 60
HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


class CheckError(Exception):
    """The check could not run, so nothing may be published."""


def default_root() -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    result = subprocess.run(["git", "-C", here, "rev-parse", "--git-common-dir"],
                            capture_output=True, text=True, timeout=GIT_TIMEOUT)
    if result.returncode == 0 and result.stdout.strip():
        common = result.stdout.strip()
        common = common if os.path.isabs(common) else os.path.normpath(os.path.join(here, common))
        if os.path.basename(common) == ".git":
            return os.path.dirname(common)
    result = subprocess.run(["git", "-C", here, "rev-parse", "--show-toplevel"],
                            capture_output=True, text=True, timeout=GIT_TIMEOUT)
    if result.returncode == 0 and result.stdout.strip():
        return result.stdout.strip()
    return os.getcwd()


def site_repos(root: str) -> dict[str, str]:
    """Every site workspace listed in <root>/.site-workspaces that is a git checkout, by basename."""
    listing = os.path.join(root, SITE_WORKSPACES_FILE)
    if not os.path.isfile(listing):
        return {}
    found: dict[str, str] = {}
    with open(listing, encoding="utf-8") as fp:
        for raw in fp:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            path = os.path.normpath(line if os.path.isabs(line) else os.path.join(root, line))
            if not (os.path.isdir(path) and os.path.exists(os.path.join(path, ".git"))):
                continue
            name = os.path.basename(path)
            if name in found and os.path.realpath(found[name]) != os.path.realpath(path):
                raise CheckError(f"{SITE_WORKSPACES_FILE} lists two distinct workspaces named {name}")
            found[name] = path
    return found


# Compatibility alias for callers expecting ace3's helper name.
internal_repos = site_repos


def load_denylist_file(path: str, repo: str | None = None) -> list[dict]:
    name = repo or os.path.basename(path)
    try:
        with open(path, "rb") as fp:
            entries = tomllib.load(fp).get("term", [])
    except (OSError, UnicodeError, tomllib.TOMLDecodeError) as e:
        raise CheckError(f"{name}: cannot read denylist: {e}") from e
    if not isinstance(entries, list) or (repo is None and not entries):
        raise CheckError(f"{name}: expected a list of terms with at least one entry")
    terms = []
    for index, entry in enumerate(entries, 1):
        where = f"{name}: term {index}"
        if not isinstance(entry, dict) or not isinstance(entry.get("reason"), str) or not entry["reason"].strip():
            raise CheckError(f"{where} has no reason")
        if ("text" in entry) == ("regex" in entry):
            raise CheckError(f"{where} needs exactly one of text or regex")
        value = entry.get("text", entry.get("regex"))
        if not isinstance(value, str) or not value.strip():
            raise CheckError(f"{where} needs a non-empty string")
        if "text" in entry:
            value = r"\s+".join(re.escape(word) for word in value.split())
        try:
            pattern = re.compile(value, re.IGNORECASE)
        except (re.error, OverflowError, RecursionError) as e:
            raise CheckError(f"{where}: bad regex: {e}") from e
        terms.append({"repo": name, "reason": entry["reason"], "pattern": pattern})
    return terms


def load_terms(root: str, required: list[str] | None = None) -> list[dict]:
    repos = site_repos(root)
    terms, found = [], []
    for name, path in sorted(repos.items()):
        denylist = os.path.join(path, DENYLIST)
        if not os.path.exists(denylist):
            continue
        found.append(name)
        terms.extend(load_denylist_file(denylist, name))
    req = list(required) if required is not None else sorted(repos)
    missing = [name for name in req if name not in found]
    if missing:
        raise CheckError(f"no {DENYLIST} in {', '.join(missing)}")
    if repos and not found:
        raise CheckError(f"no {DENYLIST} in any site workspace listed in {SITE_WORKSPACES_FILE}; nothing may be published until one exists")
    return terms


def scan(terms: list[dict], text: str, source: str, first_line: int = 1, lines: list[int] | None = None) -> list[dict]:
    """Each term matched against the whole text, so a phrase that wraps onto the next line still
    matches; a hit is reported on the line its match starts, never printing the matched text."""
    hits = []
    for term in terms:
        for match in term["pattern"].finditer(text):
            index = text.count("\n", 0, match.start())
            line = lines[index] if lines else first_line + index
            hit = {"source": source, "line": line, "repo": term["repo"], "reason": term["reason"]}
            if hit not in hits:
                hits.append(hit)
    return sorted(hits, key=lambda h: h["line"])


def git(repo: str, *args: str) -> str:
    try:
        # bytes, not text: text mode turns a lone CR into a line break, which would split a line of content
        result = subprocess.run(["git", "-C", repo, *args], capture_output=True, timeout=GIT_TIMEOUT)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise CheckError(f"git {' '.join(args)}: {e}") from e
    if result.returncode:
        raise CheckError(f"git {' '.join(args)} failed: {result.stderr.decode('utf-8', 'replace').strip()}")
    return result.stdout.decode("utf-8", "replace")


# pinned against the user's git config: unquoted UTF-8 paths, a/ and b/ prefixes
DIFF = ["-c", "core.quotePath=false", "diff", "--no-color", "--no-ext-diff", "--src-prefix=a/", "--dst-prefix=b/", "-M"]


def added_lines(diff: str) -> dict[str, list[tuple[int, str]]]:
    """The added lines of each file in a diff, with their line numbers. Hunks are read by the
    counts in their @@ header, so a line that only looks like a header is still read as content;
    a header this cannot read stops the check rather than skip what follows it."""
    files: dict[str, list[tuple[int, str]]] = {}
    path, line, old_left, new_left = None, 0, 0, 0
    for text in diff.split("\n"):
        if old_left > 0 or new_left > 0:
            if text.startswith("\\"):
                continue
            kind, content = text[:1], text[1:]
            if kind not in ("+", "-", " "):
                raise CheckError("cannot read a line of the diff inside a hunk; nothing may be published unchecked")
            if kind == "+":
                if path is not None:
                    files.setdefault(path, []).append((line, content))
                line, new_left = line + 1, new_left - 1
            elif kind == "-":
                old_left -= 1
            else:
                line, old_left, new_left = line + 1, old_left - 1, new_left - 1
            continue
        if text.startswith("+++ "):
            if text == "+++ /dev/null":
                path = None
            elif text.startswith("+++ b/"):
                path = text[6:]
            else:
                raise CheckError(f"cannot read the diff header {text[:4]!r}...; nothing may be published unchecked")
        elif match := HUNK.match(text):
            line = int(match.group(3))
            old_left = int(match.group(2)) if match.group(2) is not None else 1
            new_left = int(match.group(4)) if match.group(4) is not None else 1
    return files


def scan_range(terms: list[dict], repo: str, range_: str, branch: str | None) -> list[dict]:
    hits = []
    if branch:
        hits += scan(terms, branch, "branch name")
    for sha in git(repo, "rev-list", range_).split():
        hits += scan(terms, git(repo, "log", "-1", "--format=%B", sha), f"commit {sha[:12]} message")
    # a file's name is the matched text, so its hits do not say which file
    for name in git(repo, *DIFF, "--name-only", "-z", "--diff-filter=ACR", range_).split("\0"):
        if name:
            hits += [{**h, "line": 0} for h in scan(terms, name, "file name")]
    for path, lines in added_lines(git(repo, *DIFF, range_)).items():
        hits += scan(terms, "\n".join(text for _, text in lines), path, lines=[number for number, _ in lines])
    return hits


def format_hits(hits: list[dict]) -> str:
    return "; ".join(f"{h['source']}:{h['line']} ({h['repo']}: {h['reason']})" for h in hits)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", "--core", dest="root",
                        help="the ace-rs checkout whose .site-workspaces lists site repos (default: this checkout)")
    sources = parser.add_mutually_exclusive_group()
    sources.add_argument("--denylist", action="append", metavar="PATH",
                         help="check only these explicit TOML files, each with at least one term")
    sources.add_argument("--require", action="append", default=None,
                        help="site workspace name that must have a denylist (default: every workspace in .site-workspaces)")
    parser.add_argument("--file", action="append", default=[], help="a file of text to check (default: stdin)")
    parser.add_argument("--range", help="check commits A..B: their messages, file names, and added lines")
    parser.add_argument("--repo", help="the repo --range is in (default: --root)")
    parser.add_argument("--branch", help="a branch name to check with --range")
    args = parser.parse_args()

    root = os.path.abspath(args.root or default_root())
    try:
        if args.denylist:
            terms = [term for path in args.denylist for term in load_denylist_file(path)]
        else:
            terms = load_terms(root, args.require)
        if args.range:
            hits = scan_range(terms, os.path.abspath(args.repo or root), args.range, args.branch)
        elif args.file:
            hits = []
            for path in args.file:
                with open(path, encoding="utf-8", errors="replace") as fp:
                    hits += scan(terms, fp.read(), path)
        else:
            hits = scan(terms, sys.stdin.read(), "stdin")
    except (CheckError, OSError) as e:
        print(json.dumps({"ok": False, "error": str(e)}, indent=2))
        return 2
    print(json.dumps({"ok": not hits, "terms": len(terms), "hits": hits}, indent=2))
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
