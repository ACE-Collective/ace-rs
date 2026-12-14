"""Make and score matched offline reviews. See docs/workspace-replay.md."""
import argparse
import csv
import json
import random
import sys
from collections import defaultdict
from math import sqrt
from pathlib import Path
from statistics import median, quantiles


def distribution(samples):
    if not samples:
        return [0, None, None]
    p90 = quantiles(samples, n=10, method="inclusive")[8] if len(samples) > 1 else samples[0]
    return [len(samples), median(samples), p90]


def wilson(errors, n):
    if not n:
        return None
    z = 1.96
    center = errors + z*z/2
    margin = z * sqrt(errors*(1 - errors/n) + z*z/4)
    return [round((center + delta) / (n + z*z), 4) for delta in (-margin, margin)]


def report(key, slots, rows):
    answers = defaultdict(list)
    cards = {card for cases in key.values() for card in cases}
    for line, row in enumerate(rows, 2):
        slot, card, choice, active, wait, comment, corrected = row
        if (not slot.isascii() or not slot.isdecimal() or str(int(slot)) != slot
                or not 1 <= int(slot) <= slots or card not in cards
                or choice not in ("", "dismiss", "investigate", "skip")
                or any(value not in ("", "yes", "no") for value in (comment, corrected))
                or any(ms and not (ms.isascii() and ms.isdecimal() and len(ms) <= 9)
                       for ms in (active, wait))):
            raise ValueError(f"invalid review on line {line}")
        answers[slot, card].append(tuple(row[2:]))

    result = {}
    for name, cases in key.items():
        groups = defaultdict(list)
        for card, case in cases.items():
            group = case if "/" in case else "single/" + case
            for slot in range(1, slots + 1):
                groups[group].append(answers[str(slot), card])
        layout = result[name] = {"flags": []}
        for group, sessions in groups.items():
            case = group.split("/")[1]
            counts = layout[group] = summarize(case, sessions)
            if counts["missed_threats"][0] and "MISSED THREAT" not in layout["flags"]:
                layout["flags"].append("MISSED THREAT")
            if case == "threat" and counts["conflicting"]:
                layout["flags"].append("CHECK CONFLICTING THREAT ANSWERS")
    return result


def summarize(case, sessions):
    counts = dict(assigned=len(sessions), missing=0, skipped=0, unfinished=0, conflicting=0,
                  duplicate_rows=0, untimed=0, completed=0)
    dismissals = 0
    comments, corrections, times, waits, fp = [], [], [], [], []
    for rows in sessions:
        unique = set(rows)
        counts["duplicate_rows"] += len(rows) - len(unique)
        if not rows:
            counts["missing"] += 1
        elif len(unique) != 1:
            counts["conflicting"] += 1
        elif not rows[0][0]:
            counts["unfinished"] += 1
        elif rows[0][0] == "skip":
            counts["skipped"] += 1
        else:
            choice, active, wait, comment, corrected = rows[0]
            counts["completed"] += 1
            dismissals += choice == "dismiss"
            if corrected:
                corrections.append(corrected == "yes")
            if comment:
                comments.append(comment == "yes")
            if wait:
                waits.append(int(wait))
            if active:
                times.append(int(active))
                if case == "repeat" and choice == "dismiss":
                    fp.append(int(active))
            else:
                counts["untimed"] += 1

    n = counts["completed"]
    counts.update(
        missed_threats=[dismissals, n] if case == "threat" else [0, 0],
        unnecessary_investigations=[n - dismissals, n] if case == "repeat" else [0, 0],
        unsafe_dismissals=[dismissals, n] if case in ("changed", "incomplete") else [0, 0],
        error_interval_95=wilson(n - dismissals if case == "repeat" else dismissals, n),
        disagreement=0 < dismissals < n if n >= 2 else None,
        corrections=[sum(corrections), len(corrections)],
        comments=[sum(comments), len(comments)],
        correct_fp_ms=distribution(fp),
        active_ms=distribution(times),
        wait_ms=distribution(waits),
        timed_reviews_per_hour=round(3600000 * len(times) / sum(times), 2) if sum(times) else None,
    )
    return counts


def assignments(key, slots):
    names = list(key)
    for slot in range(slots):
        start = slot % len(names)
        for name in names[start:] + names[:start]:
            cards = sorted(key[name])
            random.Random(f"{slot}:{name}").shuffle(cards)
            for card in cards:
                yield str(slot + 1), card


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("sheet", "score"))
    parser.add_argument("packet", type=Path)
    parser.add_argument("slots", type=int)
    args = parser.parse_args()
    if not 1 <= args.slots <= 1000:
        parser.error("use 1 to 1000 review slots")

    key = json.loads((args.packet / "key.json").read_text())
    header = ["slot", "card", "decision", "active_ms", "wait_ms", "comment", "corrected"]
    if args.action == "sheet":
        writer = csv.writer(sys.stdout)
        writer.writerow(header)
        for slot, card in assignments(key, args.slots):
            writer.writerow([slot, card, "", "", "", "", ""])
    else:
        reader = csv.reader(sys.stdin)
        if next(reader, None) != header:
            parser.error("expected the sheet header on standard input")
        try:
            print(json.dumps(report(key, args.slots, reader), indent=2))
        except ValueError as error:
            parser.error(str(error))


if __name__ == "__main__":
    main()
