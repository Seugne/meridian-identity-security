#!/usr/bin/env python3
"""Compare the lab directory with private expectations without printing identities.

Supply a local JSON file outside the repository. Required fields:
accounts (list of records), conflicts (list of expected account keys), and
counts (joiners, movers, leavers and orphans). Each record has a key and
optional employee_id, enabled, exact_groups, required, forbidden or inherited.
"""
import argparse
import json
from pathlib import Path


def verify(accounts, expected, effective, conflicts, counts):
    if not expected["accounts"]:
        raise ValueError("Empty account checks")
    failures = []
    for index, row in enumerate(expected["accounts"], 1):
        account = accounts.get(row["key"])
        label = f"Record {index}"
        if account is None:
            failures.append(label + " missing")
            continue
        direct = set(account["groups"])
        for attr in ("employee_id", "enabled"):
            if attr in row and account[attr] != row[attr]:
                failures.append(label + " " + attr)
        if "exact_groups" in row and direct != set(row["exact_groups"]):
            failures.append(label + " direct memberships")
        if not set(row.get("required", [])) <= direct:
            failures.append(label + " required memberships")
        if direct.intersection(row.get("forbidden", [])):
            failures.append(label + " forbidden memberships")
        if row.get("inherited") and not set(row["inherited"]) <= (set(effective(direct)) - direct):
            failures.append(label + " inherited memberships")
    if set(expected["conflicts"]) != set(conflicts):
        failures.append("Separation of duties")
    if expected["counts"] != counts:
        failures.append("Lifecycle totals")
    return failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("expectations", type=Path)
    args = parser.parse_args()
    expected = json.loads(args.expectations.read_text(encoding="utf-8"))
    from iga_lifecycle import ad_list_accounts, check_sod, effective_groups, classify, read_hr_csv
    accounts = ad_list_accounts()
    inventory = classify(read_hr_csv(), accounts)
    counts = {k: len(inventory[k]) for k in ("joiners", "movers", "leavers", "orphans")}
    conflicts = {key for key, _, _ in check_sod(accounts)}
    failures = verify(accounts, expected, effective_groups, conflicts, counts)
    if failures:
        raise SystemExit("Failed checks — " + ", ".join(failures))
    print("All expected lifecycle checks passed.")


if __name__ == "__main__":
    main()
