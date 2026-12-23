#!/usr/bin/env python3
"""
iga_lifecycle.py — mostly given, working script.

The joiner/mover/leaver lifecycle, the reports, and the logging are
given, same as every other TP: read them, run them, test them, don't
rewrite them. Two pieces are left for you to write: `effective_groups`
(R7) and `apply_review_decisions` (R6). The script always runs end to
end, nothing crashes, those two just do nothing useful yet, so R6 and
R7's tests will come back wrong/incomplete until you write them. Each
has the objective and the logic already explained in its own
docstring and in the README. You're writing the "how", not inventing
the "what" or "why".
"""
import csv
import subprocess
from datetime import date, datetime

DEPARTMENT_GROUP = {
    "Finance": "Finance",
    "Engineering": "Engineering",
    "IT": "IT-Admins",
    "Plant Operations": "Plant-Ops",
}
BASE_DN = "DC=meridian,DC=local"
OU_FOR_DEPARTMENT = {
    "Finance": "OU=Corporate",
    "Engineering": "OU=Plant-Alpha",
    "IT": "OU=IT",
    "Plant Operations": "OU=Plant-Alpha",
    "Contractors": "OU=Contractors",
}
FORBIDDEN_PAIRS = [("Finance-ReadOnly", "Domain Admins")]
LOG_FILE = "action_log.txt"


def log_action(username, action, reason):
    with open(LOG_FILE, "a") as f:
        f.write(f"{datetime.now().isoformat()} | {username} | {action} | {reason}\n")


# --- Phase 1: read the sources -------------------------------------------
def read_hr_csv(path="hr-roster.csv"):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def ad_list_accounts():
    out = subprocess.run(
        ["docker", "exec", "dc01", "ldapsearch", "-x", "-H", "ldap://localhost:389",
         "-D", "identity-1@example.invalid", "-y", "/run/secrets/meridian_ldap",
         "-b", BASE_DN, "(objectClass=user)",
         "sAMAccountName", "employeeID", "memberOf", "userAccountControl"],
        capture_output=True, text=True, check=True,
    ).stdout
    accounts, current, username = {}, {}, None
    for line in out.splitlines():
        if line.startswith("dn: "):
            if username:
                accounts[username] = current
            current = {"employee_id": None, "groups": [], "enabled": True}
            username = None
        elif line.startswith("sAMAccountName: "):
            username = line.split(": ", 1)[1].strip()
        elif line.startswith("employeeID: "):
            current["employee_id"] = line.split(": ", 1)[1].strip()
        elif line.startswith("memberOf: "):
            dn = line.split(": ", 1)[1].strip()
            current["groups"].append(dn.split(",")[0].replace("CN=", ""))
        elif line.startswith("userAccountControl: "):
            uac = int(line.split(": ", 1)[1].strip())
            current["enabled"] = not (uac & 2)
    if username:
        accounts[username] = current
    return accounts


# --- Phase 1: reconciliation ----------------------------------------------
def classify(hr_rows, ad_accounts):
    hr_by_id = {row["EmployeeID"]: row for row in hr_rows}
    ad_by_id = {acc["employee_id"]: (u, acc) for u, acc in ad_accounts.items() if acc["employee_id"]}
    joiners, movers, leavers, already_ok = [], [], [], []

    for emp_id, row in hr_by_id.items():
        is_leaver = row["EndDate"] and date.fromisoformat(row["EndDate"]) < date.today()
        if emp_id not in ad_by_id:
            joiners.append(row)
            continue
        username, acc = ad_by_id[emp_id]
        correct_group = DEPARTMENT_GROUP.get(row["Department"])
        if is_leaver and acc["enabled"]:
            leavers.append((row, username, acc))
        elif correct_group and correct_group not in acc["groups"]:
            movers.append((row, username, acc, correct_group))
        else:
            already_ok.append((row, username, acc))

    SYSTEM_ACCOUNTS = {"Administrator", "Guest", "krbtgt"}
    SERVICE_ACCOUNTS = {"svc-erp", "plant-op"}
    orphans = [
        (user, acc) for user, acc in ad_accounts.items()
        if not acc["employee_id"] and user not in SYSTEM_ACCOUNTS and user not in SERVICE_ACCOUNTS
        and not user.endswith("$")
    ]
    return {"joiners": joiners, "movers": movers, "leavers": leavers,
            "orphans": orphans, "already_ok": already_ok}


# --- Phase 2: the four provisioning building blocks ------------------------
def apply_joiner(row):
    """Inbound provisioning + attribute rule + outbound provisioning,
    all in one: a new HR row becomes a new AD account with exactly its
    department's birthright group."""
    first, last = row["Name"].split()[0], row["Name"].split()[-1]
    username = (first[0] + last).lower()
    ou = OU_FOR_DEPARTMENT[row["Department"]]

    subprocess.run(["docker", "exec", "dc01", "samba-tool", "user", "create",
                     username, "--random-password", "--userou", ou], check=True)

    dn = f"CN={username},{ou},{BASE_DN}"
    ldif = f"dn: {dn}\nchangetype: modify\nreplace: employeeID\nemployeeID: {row['EmployeeID']}\n"
    subprocess.run(["docker", "exec", "-i", "dc01", "ldbmodify", "-H", "/var/lib/samba/private/sam.ldb"],
                    input=ldif, text=True, check=True)

    group = DEPARTMENT_GROUP[row["Department"]]
    subprocess.run(["docker", "exec", "dc01", "samba-tool", "group", "addmembers", group, username], check=True)
    log_action(username, "joiner-provisioned", f"HR row {row['EmployeeID']}, birthright group {group}")
    return username


def apply_mover(row, username, acc, correct_group):
    """Lifecycle workflow: a department change adds the new birthright
    group and removes every OTHER department group, old access doesn't
    linger alongside the new."""
    for g in acc["groups"]:
        if g in DEPARTMENT_GROUP.values() and g != correct_group:
            subprocess.run(["docker", "exec", "dc01", "samba-tool", "group", "removemembers", g, username], check=True)
            log_action(username, "mover-group-removed", f"{g} no longer matches HR department")
    subprocess.run(["docker", "exec", "dc01", "samba-tool", "group", "addmembers", correct_group, username], check=True)
    log_action(username, "mover-group-added", f"{correct_group} matches new HR department")


def apply_leaver(row, username, acc):
    """Leaver: disable + strip every group. Not deleted — the lecture's
    own rule is disable now, delete later."""
    for g in acc["groups"]:
        subprocess.run(["docker", "exec", "dc01", "samba-tool", "group", "removemembers", g, username], check=True)
    subprocess.run(["docker", "exec", "dc01", "samba-tool", "user", "disable", username], check=True)
    log_action(username, "leaver-disabled", f"EndDate {row['EndDate']} has passed")


# --- Phase 3: govern ---------------------------------------------------
def ad_group_parents(group):
    """A group can itself be a member of another group. This queries
    one group's OWN memberOf, same idea as ad_list_accounts() but for
    a group instead of a person. Given, you don't need to touch this."""
    out = subprocess.run(
        ["docker", "exec", "dc01", "ldapsearch", "-x", "-H", "ldap://localhost:389",
         "-D", "identity-1@example.invalid", "-y", "/run/secrets/meridian_ldap",
         "-b", BASE_DN, f"(sAMAccountName={group})", "memberOf"],
        capture_output=True, text=True, check=True,
    ).stdout
    return [line.split(": ", 1)[1].split(",")[0].replace("CN=", "")
            for line in out.splitlines() if line.startswith("memberOf: ")]


def effective_groups(direct_groups):
    """R7, write this: resolve NESTED group membership, not just
    direct membership.

    Objective: jmoreau's `memberOf` only ever lists Finance-ReadOnly
    directly, never Domain Admins. He's a Domain Admin anyway, because
    Finance-ReadOnly is ITSELF a member of Domain Admins, one level up.
    A flat memberOf check on the person misses this entirely, same
    reason TP1 needed BloodHound instead of a plain directory query.

    Logic: start from `direct_groups`. For each group in there, use
    ad_group_parents(group) (given, above) to get the groups THAT
    group belongs to. Add any new ones to your result and keep walking
    up from them too, until no group gives you a parent you haven't
    already seen. This is a walk up a membership graph, the same shape
    as walking up a folder tree to the root.

    Return: a set of every group name reachable this way, direct or
    nested, including the ones in `direct_groups` itself.

    As shipped below, this only returns the direct groups, it doesn't
    walk up at all. That's the naive version the lecture warns about,
    not a working answer: check_sod() below will run fine but won't
    find jmoreau/slaurent until you fix this.
    """
    # R7: traversal of direct and nested memberships, cycle-safe.
    groups = set(direct_groups)
    pending = list(groups)
    while pending:
        group = pending.pop()
        for parent in ad_group_parents(group):
            if parent not in groups:
                groups.add(parent)
                pending.append(parent)
    return groups


def check_sod(ad_accounts, forbidden_pairs=FORBIDDEN_PAIRS):
    """Flags any account holding BOTH halves of a forbidden pair,
    using effective_groups() above. Given, don't need to touch this,
    but it's only as correct as effective_groups() is."""
    violations = []
    for user, acc in ad_accounts.items():
        eff = effective_groups(acc["groups"])
        for a, b in forbidden_pairs:
            if a in eff and b in eff:
                violations.append((user, a, b))
    return violations


def generate_manager_reviews(hr_rows, ad_accounts):
    """One file per manager: their reports' current entitlements."""
    ad_by_id = {acc["employee_id"]: (u, acc) for u, acc in ad_accounts.items() if acc["employee_id"]}
    by_manager = {}
    for row in hr_rows:
        if row["Manager"]:
            by_manager.setdefault(row["Manager"], []).append(row)

    files = []
    for mgr, reports in by_manager.items():
        lines = []
        for r in reports:
            match = ad_by_id.get(r["EmployeeID"])
            groups = match[1]["groups"] if match else ["NO AD ACCOUNT"]
            lines.append(f"{r['Name']} ({r['EmployeeID']}): {groups}")
        fname = f"review_{mgr.replace(' ', '_')}.txt"
        with open(fname, "w") as f:
            f.write("\n".join(lines))
        files.append(fname)
    return files


def apply_review_decisions(decisions_path="decisions.csv"):
    """R6, write this: enforce a manager's access-review decision for
    real, not just record it.

    Objective: a manager reviews generate_manager_reviews()'s output
    and decides keep/remove per entitlement. That decision has to
    become an actual AD group removal, not stay a note in a file.

    Logic: decisions.csv has columns Username,Group,Decision. Read it
    (csv.DictReader, same pattern as read_hr_csv() above). For every
    row where Decision is "remove" (case-insensitive, strip whitespace):
    run `samba-tool group removemembers <Group> <Username>` the same
    way apply_mover()/apply_leaver() above call samba-tool, then call
    log_action(username, "review-removed", a short reason). Rows
    marked "keep" do nothing.

    Return: the list of decision rows you actually applied (the
    "remove" ones).

    As shipped below, this reads the file and does nothing with it,
    that's the gap: decisions.csv says to remove jmoreau's
    Finance-ReadOnly, but nothing acts on it until you fill in the
    loop.
    """
    try:
        with open(decisions_path, newline="") as f:
            decisions = list(csv.DictReader(f))
    except FileNotFoundError:
        return []
    applied = []
    current = ad_list_accounts()
    for row in decisions:
        if row["Decision"].strip().lower() != "remove":
            continue
        username = row["Username"].strip()
        group = row["Group"].strip()
        if not username or not group or username not in current:
            raise ValueError("Invalid review decision for an unknown/empty account or group")
        # R5: idempotence - do not remove or log a membership twice.
        if group not in current[username]["groups"]:
            continue
        subprocess.run(
            ["docker", "exec", "dc01", "samba-tool", "group", "removemembers", group, username],
            check=True,
        )
        log_action(username, "review-removed", f"manager review: remove {group}")
        current[username]["groups"].remove(group)
        applied.append(row)
    return applied


# --- Phase 4: measure and prove --------------------------------------------
def generate_report(before, after, sod_violations, touched):
    lines = [
        "=== TP5 IGA report ===",
        f"Orphans before: {len(before['orphans'])} | after: {len(after['orphans'])}",
        f"SoD violations: {len(sod_violations)} -> {[v[0] for v in sod_violations]}",
        f"Accounts touched by the lifecycle run: {len(touched)} -> {touched}",
    ]
    report = "\n".join(lines)
    print(report)
    with open("after_report.txt", "w") as f:
        f.write(report + "\n")
    return report


def main():
    hr_rows = read_hr_csv()
    ad_accounts = ad_list_accounts()
    before = classify(hr_rows, ad_accounts)

    print(f"Before-report: Joiners {len(before['joiners'])}, Movers {len(before['movers'])}, "
          f"Leavers {len(before['leavers'])}, Orphans {len(before['orphans'])}")

    touched = []
    for row in before["joiners"]:
        touched.append(apply_joiner(row))
    for row, username, acc, correct_group in before["movers"]:
        apply_mover(row, username, acc, correct_group)
        touched.append(username)
    for row, username, acc in before["leavers"]:
        apply_leaver(row, username, acc)
        touched.append(username)

    review_files = generate_manager_reviews(hr_rows, ad_list_accounts())
    print(f"Manager review files written: {review_files}")
    applied = apply_review_decisions()
    print(f"Review decisions applied: {len(applied)}")

    ad_accounts_after = ad_list_accounts()
    after = classify(hr_rows, ad_accounts_after)
    sod_violations = check_sod(ad_accounts_after)

    generate_report(before, after, sod_violations, touched)


if __name__ == "__main__":
    main()
