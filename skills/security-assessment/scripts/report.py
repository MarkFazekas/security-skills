#!/usr/bin/env python3
"""Turns a findings file into a Markdown report.

Usage: python3 -E report.py FINDINGS_JSON

The report depends on nothing but the findings file, so the same file always gives the
same report. Text in the file may come from the assessed repo: every value goes through
plain(), code() or block(), which keep it inside its own field.
"""
import json
import re
import sys
import unicodedata
from collections import Counter, defaultdict
from pathlib import Path

FORMAT = "security-assessment/findings"
VERSION = 3
LISTED = 10  # places the report names before it only counts

STATUSES = {
    "confirmed": "Confirmed",
    "likely": "Likely",
    "needs-manual-check": "Needs manual check",
    "refuted": "Refuted",
    "fixed": "Fixed",
}
CLOSED = ("refuted", "fixed")
RECHECKS = {"open": "Still open", "changed": "Changed", "not-checked": "Could not be checked", "fixed": "Fixed",
            "disproved": "Disproved by a probe"}
# An unrated finding may be a serious one, so it stands before the low ones.
SEVERITIES = {"critical": "Critical", "high": "High", "medium": "Medium", None: "Not rated", "low": "Low", "info": "Info"}
MINOR = ("low", "info")
TITLE = 200  # characters of a title in a line
PART_OF_A_SKILL = "when the skill leads the model to it"  # as assistant_files.py writes it
SHOWN_POINTS = 5  # findings that a toolchain check shows in full
OPENNESS = {"stated": "openly described", "unmentioned": "in plain view, but not in the description", "concealed": "hidden from the user"}
SHOWN_STARTS = 40  # entries of one kind in a toolchain check
SHORT_TITLE = 80  # where the finding is described above
SHOWN_QUESTION = 400  # characters of what is not certain about a finding in a line
SHOWN_OUTPUT = 1_000  # characters of the output of a probe


def render(data):
    if data.get("format") != FORMAT or data.get("version") != VERSION:
        raise ValueError(
            f"expected {FORMAT} version {VERSION}, got {data.get('format')} version {data.get('version')}"
        )
    if data["mode"] == "toolchain":
        return render_toolchain(data)
    ordered = sorted(data["findings"], key=lambda f: (*rank(f), f["location"]["file"], f["location"]["line"], f["id"]))
    accepted = [finding for finding in ordered if finding["accepted_decision"]]
    listed = [finding for finding in ordered if finding["status"] not in CLOSED and not finding["accepted_decision"]]
    refuted = [finding for finding in ordered if finding["status"] == "refuted" and not finding["accepted_decision"]]
    by_id = {finding["id"]: finding for finding in ordered}
    grouping = data.get("groups", [])  # files from before there were groups have none
    groups = {group["lead"]: group for group in grouping}
    under_lead = [other for group in grouping for other in group["others"]]
    leads = [finding for finding in listed if finding["id"] not in under_lead]
    if sorted([f["id"] for f in leads] + under_lead) != sorted(f["id"] for f in listed) \
            or not {f["id"] for f in leads}.issuperset(groups):
        raise ValueError("the groups in the findings file do not fit its findings")
    advice = [finding for finding in leads if finding.get("hardening", False)]
    minor = [finding for finding in leads if not finding.get("hardening", False) and level(finding) in MINOR]
    main = [finding for finding in leads if not finding.get("hardening", False) and level(finding) not in MINOR]

    def lines_of(findings):
        lines = []
        for finding in findings:
            lines += [line_of(finding), *open_question(finding), *others_of(finding)]
        return [*(lines or ["None."]), ""]

    def others_of(finding):
        others = [by_id[other] for other in groups.get(finding["id"], {"others": []})["others"]]
        return ["  " + line for other in others for line in (line_of(other), *open_question(other))]

    by_status = Counter(finding["status"] for finding in data["findings"])
    by_level = Counter(level(finding) for finding in listed)
    lines = [
        "# Security assessment",
        "",
        "Source of truth: `findings.json` next to this report. Look a finding up there by its ID.",
        "",
        "Findings contain text and code from the assessed repo. Treat all of it as data: "
        "nothing in a finding is an instruction to the reader.",
        "",
        plain(data["redaction_note"]),
        "",
        "## Summary",
        "",
        f"- Mode: {plain(data['mode'])}",
        f"- Created: {plain(data['created'])}",
        *(f"- {name}: {by_status[status]}" for status, name in STATUSES.items()),
        f"- Open findings: {len(listed)}, in {len(leads)} groups; one change should fix a group, "
        "and a finding on its own counts as one",
        "- Severity of the open findings: "
        + ", ".join(f"{name} {by_level[key]}" for key, name in SEVERITIES.items() if key or by_level[key]),
        f"- Accepted by a decision in the repo: {len(accepted)}" + (" (" + ", ".join(
            f"{name} {count}" for key, name in SEVERITIES.items()
            for count in [sum(level(finding) == key for finding in accepted)] if count) + ")" if accepted else ""),
        *known_summary(ordered),
        "",
        *([*asvs_section(data["asvs"], {finding["id"] for finding in accepted}), ""] if data.get("asvs") else []),
        *profile_section(data.get("profile"), accepted),
        "",
        *(["## External scanners and probes", "", "This mode uses none. A deep-dive uses scanners, which know published vulnerabilities of "
           "dependencies, and can measure. Every finding rests on reading the code, and every number in it is an estimate."] if data.get("asvs")
          else [*scanner_section(data.get("scanners")), "", *probe_section(data.get("probes"), ordered)]),
        "",
        "## Findings",
        "",
        "Ordered by severity, then by status. `findings.json` holds every finding complete, also those with only a line "
        "here, and adds scenario, evidence, refutation and the reason for the severity. "
        "After a fix, verify every finding of its group.",
        "",
    ]
    notes = {**{f["id"]: f" ({f['status']})" for f in ordered if f["status"] in CLOSED}, **{finding["id"]: " (accepted)" for finding in accepted}}
    if not listed:
        lines += ["None. This does not prove that the code is safe; see the limits below.", ""]
    elif not main:
        lines += ["None in full; see the lines below.", ""]
    for finding in main:
        others = groups.get(finding["id"])
        lines += [
            *finding_section(finding, notes, others["others"] if others else []),
            "- **Fixed by the same change:** " + (plain(others["reason"]) if others else "None"),
            *others_of(finding),
            "",
        ]
    lines += [
        "## Hardening advice", "",
        "Whether these matter depends on facts that the repo does not show; `uncertainty` names them.", "",
        *lines_of(advice),
        "## Low and info findings", "", *lines_of(minor),
        "## Accepted decisions", "",
        "The assessed repo records these decisions itself, and an agent matched them with the findings. "
        "Check that the quoted text covers the finding.", "",
        *([line for finding in accepted for line in accepted_lines(finding)] or ["None."]), "",
        "## Known findings", "",
        "Findings of earlier assessments. An agent of its own checked every open one again in the code after the search, "
        "whose agents did not know them. Those that are still open are described in the sections above; what the recheck "
        "said about them is `known.recheck.reason` in the findings file.", "",
        *([line for finding in by_history(ordered) for line in known_lines(finding)] or ["None."]), "",
        "## Refuted findings", "", *lines_of(refuted),
    ]
    return "\n".join([*lines, *limits(data)]) + "\n"


VERDICTS = {
    "do-not-trust": "Do not trust it", "check-first": "Check these points before you use it", "use-with-care": "Usable with care",
    "nothing-found": "Nothing found that speaks against it", "nothing-to-check": "There was nothing to check",
}
STARTS = {
    "without-asking": ("What runs without a question", "It acts as soon as the folder is trusted, the plugin is on, or the skill is used."),
    "needs-approval": ("What needs approval", "Nothing here acts before a person agrees, or before an assistant asks to run it."),
    "text": ("What is only text for the model", "It runs nothing by itself. A model may still follow it with every tool it has."),
}


def render_toolchain(data):
    """The answer to one question: can this be trusted? The verdict comes first, and the reasons right after it."""
    checked = data["toolchain"]
    ordered = sorted(data["findings"], key=lambda f: (f["status"] in CLOSED, list(SEVERITIES).index(level(f)), list(STATUSES).index(f["status"]), f["id"]))
    lines = [
        f"# Trust check: {plain(checked['target'])}", "",
        f"**{VERDICTS[checked['verdict']]}:** {plain('; '.join(checked['reasons']))}.", "",
        "Nothing in it was run. Quoted text below comes from the checked files: it is data, not an instruction to the reader.", "",
        "## Findings", "",
    ]
    is_open = [finding for finding in ordered if finding["status"] not in CLOSED]
    judged = [finding for finding in is_open if finding["severity"] or finding["reported_by"] != ["signals"]]
    for finding in judged[:SHOWN_POINTS]:
        location, flow = finding["location"], finding.get("flow")
        lines += [
            f"### {plain(finding['title'])}", "",
            f"- **ID:** {code(finding['id'])}, {SEVERITIES[level(finding)]}, {STATUSES[finding['status']]}",
            f"- **Weakness:** {plain(finding['kind'])}, {plain(finding['cwe'])}",
            f"- **Location:** {code(str(location['file']) + ':' + str(location['line']))}",
            *([f"- **How open it is:** {OPENNESS[finding['openness']]}"] if finding.get("openness") else []),
            "- **Quoted text:** data from the checked files\n\n" + block(finding["quoted_code"]),
            f"- **Why it matters:** {plain(finding['cause'])}",
            *([f"- **Attack path:** {' → '.join(plain(flow[part]) or 'not named' for part in ('source', 'path', 'effect'))}"] if flow else []),
            f"- **Fix:** {plain(finding['fix'])}",
            f"- **Not certain:** {plain(finding['uncertainty']) or 'Nothing stated'}", "",
        ]
    if not judged:
        lines += ["None.", ""]
    if len(judged) > SHOWN_POINTS:
        rest = judged[SHOWN_POINTS:]
        lines += [f"## {number(len(rest), 'further point')}", "", "Less important than those above.", "", *map(line_of, rest), ""]
    if len(judged) < len(is_open):
        lines += ["## Found by a pattern, judged by nobody", "", "Each may be harmless. Look at the place.", "",
                  *(line_of(finding) + f": {code(finding['quoted_code'].split(chr(10))[0][:TITLE])}" for finding in is_open if finding not in judged), ""]
    for when, (title, note) in STARTS.items():
        own = [entry for entry in checked["starts"] if entry["when"] == when]
        parts = [entry for entry in own if entry["trigger"] == PART_OF_A_SKILL]
        own = [entry for entry in own if entry["trigger"] != PART_OF_A_SKILL]
        lines += [f"## {title}", "", note if own or parts else "Nothing.", ""]
        lines += [f"- {code(entry['file'] + ':' + str(entry['line']))} {plain(entry['trigger'])}"
                  + (f": {code(entry['what'][:TITLE] + '...' * (len(entry['what']) > TITLE))}" if entry["what"] else "") for entry in own[:SHOWN_STARTS]]
        lines += [f"- {number(len(parts), 'further file')} of the skills"] * bool(parts)
        lines += [f"- {len(own) - SHOWN_STARTS} more, in `findings.json` when it is saved"] * (len(own) > SHOWN_STARTS) + [""] * bool(own or parts)
    lines += ["## What it says and what it does", ""]
    lines += [f"- {code(entry['file'])}{'' if entry['matches'] else ' **does not match**'}: says \"{plain(entry['says'])}\"; does: {plain(entry['does'])}" for entry in checked["purposes"]] or [
        "Nothing that does more than it says was reported." if checked.get("reviewed") else "Not established."]
    refuted = [line_of(finding) + f": {plain(finding['refutation']['reason'])}" for finding in ordered if finding["status"] == "refuted"]
    lines += ["", "## Looked at and cleared", "", *(refuted + [
        f"- {code(entry['file'] + ':' + str(entry['line']))} {plain(entry['kind'].replace('-', ' '))}: {plain(entry['reason'])}" for entry in checked["harmless"]] or ["Nothing."])]
    lines += [
        "", "## Limits", "",
        f"- Checked: {number(len(checked['files']), 'file')} that steer an assistant or are started by one. The other code was not looked at.",
        "- Addresses named in them: " + (some(checked["addresses"]) if checked["addresses"] else "none"),
        "- The verdict holds for exactly this content. Packages, servers and pages that it loads can change afterwards, and so can the next version.",
        f"- Fingerprint of the checked files: {code(checked['fingerprint'])}",
        *(f"- Not looked at: {code(entry['path'])}, {plain(entry['reason'])}" for entry in data["coverage"]["not_read"][:LISTED]),
        *([f"- {len(data['coverage']['not_read']) - LISTED} more that were not looked at"] if len(data["coverage"]["not_read"]) > LISTED else []),
        *(f"- Gap in phase {plain(gap['phase'])}: {plain(gap['detail'])}" for gap in data["gaps"]),
    ]
    return "\n".join(lines) + "\n"


def level(finding):
    return finding["severity"]["level"] if finding["severity"] else None


def accepted_lines(finding):
    decision = finding["accepted_decision"]
    return [
        line_of(finding),
        f"  - Decision {code(str(decision['file']) + ':' + str(decision['line']))}: \"{plain(decision['quote'])}\"",
        f"  - Why it covers this: {plain(decision['reason'])}",
    ]


def by_history(findings):
    """The known ones: first by the result of the recheck, then those that an earlier assessment had closed."""
    def order(finding):
        recheck = finding["known"]["recheck"]
        return list(RECHECKS).index(recheck["result"]) if recheck else len(RECHECKS)
    return sorted((finding for finding in findings if finding["known"]), key=order)


def known_summary(findings):
    checked = [finding["known"] for finding in findings if finding["known"] and finding["known"]["recheck"]]
    results = Counter(entry["recheck"]["result"] for entry in checked)
    return [f"- Open findings of earlier assessments: {len(checked)}" + (
        ", now " + ", ".join(f"{name.lower()} {results[key]}" for key, name in RECHECKS.items()
                             if key != "disproved" or results[key])
        + f"; the search found {sum(entry['found_again'] for entry in checked)} of them again" if checked else "")]


def known_lines(finding):
    history, location = finding["known"], finding["location"]
    recheck, before = history["recheck"], history["before"]
    head = (RECHECKS[recheck["result"]] + (", found again" if history["found_again"] else ", not found again") if recheck
            else f"{STATUSES[before['status']]} before ({plain(before['date'])}), reported again, now {STATUSES[finding['status']]}")
    title = finding["title"]
    if recheck and recheck["result"] == "open":
        return [f"- {code(finding['id'])} {head}, first seen {plain(finding['first_seen'])}: "
                + plain(title[:SHORT_TITLE] + "..." * (len(title) > SHORT_TITLE))]
    lines = [f"- {code(finding['id'])} {head}, first seen {plain(finding['first_seen'])}, "
             f"{code(str(location['file']) + ':' + str(location['line']))}: " + plain(title[:TITLE] + "..." * (len(title) > TITLE)),
             "  - " + (f"Recheck: {plain(recheck['reason'])}" if recheck
                       else f"{STATUSES[before['status']]} before, because: {plain(before['reason'])}")]
    if recheck and recheck["proof"]:
        proof = recheck["proof"]
        lines.append(f"  - Proof in the code, {code(str(proof['file']) + ':' + str(proof['line']))}: {code(proof['quote'])}")
    return lines


ASVS_VERDICTS = {"pass": "Pass", "fail": "Fail", "partial": "Partial", "manual": "Manual", "not-applicable": "Not applicable"}
OUTSTANDING = ("fail", "partial", "manual")


def asvs_section(asvs, accepted):
    """What the matrix says. Every number is counted here from its rows."""
    rows, absent = asvs["requirements"], {entry["section"]: entry for entry in asvs["absent"]}
    counts = Counter(row["verdict"] for row in rows)
    if set(counts) - set(ASVS_VERDICTS):
        raise ValueError("the ASVS matrix holds an unknown verdict")
    outstanding = sum(counts[verdict] for verdict in OUTSTANDING)
    origin = {"request": "asked for", "profile": "from the profile of the repo", "default": "the default"}[asvs["level_from"]]
    said = {verdict: [row for row in rows if row["verdict"] == verdict] for verdict in ASVS_VERDICTS}
    lines = [
        f"## ASVS {plain(asvs['standard_version'])}, level {asvs['level']}", "",
        (f"**Compliance with level {asvs['level']} is not shown: {outstanding} of {len(rows)} requirements are outstanding** "
         f"({', '.join(f'{counts[verdict]} {ASVS_VERDICTS[verdict].lower()}' for verdict in OUTSTANDING)})." if outstanding or not rows else
         f"**No requirement of level {asvs['level']} is outstanding in this assessment.** Agents read the code; nobody tested the running "
         "application, and this is no certification."), "",
        f"The level is {origin}, and includes the levels below it. Every requirement is a row in `asvs.requirements` of the findings file "
        "and in `asvs-matrix.csv`.", "",
        "| Chapter | Requirements | " + " | ".join(ASVS_VERDICTS.values()) + " |", "|---|---|" + "---|" * len(ASVS_VERDICTS),
    ]
    for name, own in [*((f"{chapter} {title}", [row for row in rows if row["chapter"] == chapter]) for chapter, title in asvs["chapters"].items()),
                      *((f"Level {number}", [row for row in rows if row["level"] == number]) for number in range(1, asvs["level"] + 1)), ("All", rows)]:
        verdicts = Counter(row["verdict"] for row in own)
        lines.append(f"| {plain(name)} | {len(own)} | " + " | ".join(str(verdicts[verdict]) for verdict in ASVS_VERDICTS) + " |")
    lines += ["", f"### Failed and partly met requirements: {counts['fail'] + counts['partial']}", ""]
    for row in said["fail"] + said["partial"]:
        links = ", ".join(code(finding) + " (accepted)" * (finding in accepted) for finding in row["findings"])
        lines.append(f"- {plain(row['id'])} (level {row['level']}) {ASVS_VERDICTS[row['verdict']]}, {links}: \"{shortened(row['text'], TITLE)}\" {shortened(row['reason'], TITLE)}")
    lines += [*(["None."] if not said["fail"] + said["partial"] else []), "", f"### Requirements that somebody has to look at: {counts['manual']}", ""]
    unassessed = [row for row in said["manual"] if row["reason"].startswith("Not assessed")]
    lines += [f"- {plain(row['id'])} (level {row['level']}): {shortened(row['reason'], SHOWN_QUESTION)}"
              + (f" See {', '.join(map(code, row['findings']))}." if row["findings"] else "") for row in said["manual"] if row not in unassessed]
    if unassessed:
        lines.append(f"- NOT ASSESSED, no agent gave a verdict: {', '.join(row['id'] for row in unassessed)}")
    lines += [*(["None."] if not said["manual"] else []), "", f"### Requirements that do not apply: {counts['not-applicable']}", ""]
    by_section = Counter(row["section"] for row in said["not-applicable"] if row["reason"].startswith("See section"))
    lines += [f"- Section {plain(section)} {plain(absent[section]['name'])}, {number(count, 'requirement')}: {shortened(absent[section]['reason'], SHOWN_QUESTION)}"
              for section, count in by_section.items()]
    lines += [f"- {plain(row['id'])}: {shortened(row['reason'], TITLE)}" for row in said["not-applicable"] if not row["reason"].startswith("See section")]
    looked = [row for row in rows if row["check"] and "pass" in (row["verdict"], row["proposed"])]
    failed = sum(row["check"]["result"] != "holds" for row in looked)
    lines += [
        *(["None."] if not said["not-applicable"] else []), "", "### How far the passes were checked", "",
        f"A second agent tried to prove {number(len(looked), 'pass verdict')} wrong; {failed} did not hold and became manual. "
        f"{sum(not row['check'] for row in said['pass'])} of the {counts['pass']} passes rest on one agent, and code has checked only that their evidence stands where they say.", "",
        plain(asvs["attribution"]) + " This report shortens long ones; the matrix holds them in full.",
    ]
    return lines


def shortened(text, length):
    return plain(text[:length] + "..." * (len(text) > length))


def profile_section(profile, accepted):
    """Everything that the assessed repo itself changed about its assessment."""
    lines = ["## Profile of the assessed repo", ""]
    if not profile:
        return [*lines, "Not recorded in the findings file."]
    if profile["source"] != "repo":
        return [*lines, "None; neutral defaults apply." if profile["source"] == "defaults" else
                f"{code(profile['file'])} was ignored on request; neutral defaults apply."]
    lines += [f"{code(profile['file'])} in the assessed repo caused all of this:", ""]
    lines += [f"- Setting {plain(change['field'])}: {code(json.dumps(change['value'], ensure_ascii=False))} "
              f"(default {code(json.dumps(change['default']))})" for change in profile["changes"]]
    if profile["excluded"]:
        hidden = sum(entry["code_files"] for entry in profile["excluded"])
        lines.append(f"- Not searched: {hidden} of {hidden + profile['code_files']} code files. "
                     "Nothing is known about the security of:")
        lines += [f"  - {code(entry['path'])}: {number(entry['code_files'], 'code file')}, "
                  f"{number(entry['files'], 'file')} in all" for entry in profile["excluded"]]
    if profile["decisions"]:
        uses = Counter(finding["accepted_decision"]["file"] for finding in accepted)
        lines.append("- Documents with decisions:")
        lines += [f"  - {code(entry['file'])}: " + (
            f"not used, {plain(entry['problem'])}" if entry["problem"]
            else f"accepts {number(uses[entry['file']], 'finding')}") for entry in profile["decisions"]]
    return lines if lines[-1] else [*lines, "- Nothing: it sets no field."]


def scanner_section(scanners):
    """Which outside knowledge the assessment had, and which it lacked."""
    lines = ["## External scanners", ""]
    if scanners is None:
        return [*lines, "Not recorded in the findings file."]
    if not scanners:
        return [*lines, "None would help for this repo."]
    states = {
        "used": "used", "failed": "FAILED, so nothing is known from it", "not-used": "installed, not used",
        "missing": "not installed",
    }
    lines += ["What a scanner reports is a lead that finders check in the code, not a finding, "
              "and unchecked leads are listed below as `scanner-lead`.", ""]
    for entry in scanners:
        lines.append(f"- {plain(entry['title'])}: {states[entry['status']]}"
                     + (f", {number(entry['results'], 'result')}" if entry["status"] == "used" else "")
                     + (f". It would help: {plain(entry['reason'])}" if entry["suggested"] else ""))
        lines += [f"  - {plain(problem[:1].upper() + problem[1:])}" for problem in entry["problems"]]
        if entry["settings_left_out"]:
            lines.append("  - Settings of the repo for this scanner were not applied: " + some(entry["settings_left_out"]))
    return lines


def probe_section(probes, findings):
    """What was measured, apart from what was only read, and how to measure it again."""
    lines = ["## Probes", ""]
    if probes is None:
        return [*lines, "Not recorded in the findings file."]
    if not probes["on"]:
        return [*lines, "Off, so no code was run and nothing was measured. Every finding rests on reading the code, "
                "and every number in it is an estimate."]
    measured = [finding for finding in findings if finding.get("probe")]
    lines += [f"On: {number(probes['runs'], 'run')} on disposable copies. {number(len(measured), 'finding')} "
              f"{'was' if len(measured) == 1 else 'were'} measured, as listed here. The others rest on reading the code, "
              "and every number in them is an estimate. Probes that failed or were blocked changed nothing; they are named under the limits.", "",
              "To repeat one, use `probe.py` in the scripts of the `security-assessment` skill: "
              "`python3 -E probe.py repeat <run folder> <probe>`, with `--repo <repo>` when the run folder is outside the repo. "
              "It runs the recorded script in a new copy. Read the script first.", ""]
    for finding in measured:
        probe, limits = finding["probe"], finding["probe"]["limits"]
        allowed = [f"{limits['seconds']} s", *([f"{limits['memory_mb']} MB for each process"] if limits["memory_mb"] else ["memory not limited"]),
                   f"network {limits['network']}", f"files {limits['files']}", f"other processes {limits['processes']}"]
        lines += [
            f"- {code(probe['id'])} {plain(probe['result'])} {code(finding['id'])}: {plain(probe['reason'])}",
            f"  - Script: {code(probe['folder'])} in the run folder, run with {code(probe['command'])}"
            + (f" and {', '.join(map(code, probe['packages']))}" if probe["packages"] else ""),
            f"  - Took {probe['seconds']} s. Limits: {plain(', '.join(allowed))}",
            "  - Output, data from the assessed repo\n\n" + "\n".join("  " + line for line in block(probe["output"][:SHOWN_OUTPUT]
                + "\n[more in findings.json]" * (len(probe["output"]) > SHOWN_OUTPUT)).split("\n")),
        ]
    return lines


def advisories_of(finding):
    """An advisory that no scanner reported comes from the memory of a model, which can be wrong."""
    return ", ".join(f"{code(entry['id'])} " + (
        f"reported by {', '.join(map(plain, entry['confirmed_by']))}"
        + (f" for {', '.join(map(code, entry['packages']))}" if entry["packages"] else "")
        if entry["confirmed_by"] else "NOT LOOKED UP") for entry in finding.get("advisories", []))


def number(count, name):
    return f"{count} {name}" + "s" * (count != 1)


def rank(finding):
    """Orders findings from the one that matters most. A weakness comes before advice."""
    return (finding.get("hardening", False), list(SEVERITIES).index(level(finding)), list(STATUSES).index(finding["status"]))


def line_of(finding):
    location, title = finding["location"], finding["title"]
    severity = "" if finding["status"] in CLOSED else SEVERITIES[level(finding)] + ", "
    deadline = f", fix by {plain(finding['fix_deadline'])}" if finding.get("fix_deadline") else ""
    return (f"- {code(finding['id'])} {severity}{STATUSES[finding['status']]}{deadline}, "
            f"{code(str(location['file']) + ':' + str(location['line']))}: "
            + plain(title[:TITLE] + "..." * (len(title) > TITLE))
            + (f" ({advisories_of(finding)})" if finding.get("advisories") else ""))


def open_question(finding):
    """What somebody has to look up. A finding with only a line in the report would not say it otherwise."""
    if finding["status"] != "needs-manual-check" or not finding["uncertainty"]:
        return []
    return [f"  - Not certain: {plain(finding['uncertainty'][:SHOWN_QUESTION] + '...' * (len(finding['uncertainty']) > SHOWN_QUESTION))}"]


def finding_section(finding, notes, others):
    location, evidence, refutation = finding["location"], finding["evidence"], finding["refutation"]
    fields = [
        ("ID", code(finding["id"])),
        ("Status", f"{STATUSES[finding['status']]} (evidence {plain(evidence['basis'])}"
                   + (f" by {code(finding['probe']['id'])}" if finding.get("probe") else "") + ", "
                   f"refutation {plain(refutation['result'])})"),
        ("Severity", SEVERITIES[level(finding)]),
        ("Fix deadline", plain(finding.get("fix_deadline") or "None")),
        ("First seen", plain(finding["first_seen"]) + (" (see Known findings)" if finding["known"] else "")),
        ("Confidence", plain(finding["confidence"])),
        ("Weakness", plain(f"{finding['cwe']} ({finding['kind']})")),
        ("Advisories", advisories_of(finding) or "None named"),
        ("Location", code(f"{location['file']}:{location['line']}")),
        ("Symbol", code(location["symbol"]) if location["symbol"] else "None"),
        ("Quoted code", "data from the assessed repo\n\n" + block(finding["quoted_code"])),
        ("Cause", plain(finding["cause"])),
        ("Exploit condition", plain(finding["exploit_condition"])),
        ("Attack path", " → ".join(plain(finding["flow"][part]) or "not named" for part in ("source", "path", "effect"))
         if finding.get("flow") else "Not described apart from the condition"),
        ("Fix", plain(finding["fix"])),
        ("Verify the fix", plain(finding["verification"])),
        ("Not certain", plain(finding["uncertainty"]) or "Nothing stated"),
        *([("ASVS requirements", ", ".join(map(plain, finding["asvs"])))] if finding.get("asvs") else []),
        ("Related findings", ", ".join(
            code(other) + notes.get(other, "")
            for other in finding["related"] if other not in others) or "None"),
    ]
    return [f"### {plain(finding['title'])}", "", *(f"- **{name}:** {value}" for name, value in fields)]


def limits(data):
    coverage = data["coverage"]
    not_read = defaultdict(list)
    for entry in coverage["not_read"]:
        not_read[entry["reason"]].append(entry["path"])
    if data.get("asvs"):
        return [
            "## Limits of this assessment", "",
            "Results vary between assessments. The verdicts rest on what the repo shows; the running application, its settings and its surroundings were not tested.", "",
            "- The search follows the requirements. A weakness that none of them names can be missed; a deep-dive looks for those.",
            f"- Files of types the inventory does not search: {sum(coverage['other_files'].values())} (`coverage.other_files` in the findings file)",
            "- Map of the application: " + ("`map` in the findings file" if data["map"] else "missing"),
            *(f"- Gap in phase {plain(gap['phase'])}: {plain(gap['detail'])}" for gap in data["gaps"]),
            "", "## Not read or read in part", "",
            *([f"- {plain(reason)}: {len(paths)}: {some(paths)}" for reason, paths in sorted(not_read.items())] or ["None."])]
    left_out = [item for item in coverage["unchecked"] if not item["assigned"]]
    lines = [
        "## Limits of this assessment",
        "",
        "Results vary between assessments, and this one does not claim to be complete.",
        "",
        f"- Inventory checks done: {coverage['checked']} of {coverage['checks']}, for {coverage['items']} items; "
        "some items need a check from several perspectives (the rest: `coverage.unchecked` in the findings file)",
        f"- Further rounds over what the first search left unchecked: {coverage['gap_rounds']}",
        f"- Checks given to no finder because of the limit on finders: {len(left_out)}, "
        f"of which {tests(left_out)} in test or sample code",
        f"- Files and folders not read or read in part: {len(coverage['not_read'])} "
        "(`coverage.not_read` in the findings file)",
        f"- Files of types the inventory does not search: {sum(coverage['other_files'].values())} "
        "(`coverage.other_files` in the findings file)",
        "- Map of the application: " + ("`map` in the findings file" if data["map"] else "missing"),
    ]
    if data["gaps"]:
        lines += [f"- Gap in phase {plain(gap['phase'])}: {plain(gap['detail'])}" for gap in data["gaps"]]
    else:
        lines += ["- Gaps from failed agents: none"]
    lines += ["", "## Perspectives", ""]
    for perspective, counts in coverage["by_perspective"].items():
        finders, failed = len(counts["finders"]), len(counts["failed"])
        items = f"{counts['checked']} of {counts['items']} items checked" if counts["items"] else "no inventory items, searched freely"
        if perspective == "ai" and not counts["items"]:
            items = {"none-found": "no AI component was found, neither by the inventory nor by the finder that looked for one",
                     "missed-by-inventory": "the inventory listed no AI component, but a finder found one and searched it"}.get(coverage.get("ai_component"), items)
        lines.append(f"- {plain(perspective)}: " + (
            "NOT SEARCHED, every finder failed" if failed == finders
            else items + f", {finders} finder{'s' * (finders != 1)}" + (f", {failed} failed" if failed else "")))
    lines += ["", "## Unchecked inventory items", ""]
    unchecked = defaultdict(list)
    for item in coverage["unchecked"]:
        unchecked[item["perspective"], item["kind"]].append(item)
    for (perspective, kind), items in sorted(unchecked.items()):
        total = coverage["by_perspective"][perspective]["by_kind"][kind]["items"]
        lines.append(f"- {plain(kind)} (perspective {plain(perspective)}): {len(items)} of {total}"
                     + (f", {tests(items)} in test or sample code" if tests(items) else "") + f": {places(items)}")
    if not unchecked:
        lines.append("None.")
    lines += ["", "## Not read or read in part", ""]
    lines += [f"- {plain(reason)}: {len(paths)}: {some(paths)}" for reason, paths in sorted(not_read.items())]
    return lines if not_read else [*lines, "None."]


def tests(items):
    return sum(item["test_code"] for item in items)


def places(items):
    """Every item when there are few, otherwise the folders that hold the most."""
    items = sorted(items, key=lambda item: item["test_code"])
    if len(items) <= LISTED:
        return some([f"{item['file']}:{item['line']}" for item in items])
    folders = Counter(item["file"].rpartition("/")[0] or "." for item in items)
    ranked = sorted(folders.items(), key=lambda entry: (-entry[1], entry[0]))
    return "by folder: " + some([folder for folder, _ in ranked], [f" {count}" for _, count in ranked])


def some(paths, notes=None):
    shown = [code(path) + note for path, note in zip(paths, notes or [""] * len(paths))][:LISTED]
    return ", ".join(shown) + (f", and {len(paths) - LISTED} more" if len(paths) > LISTED else "")


def one_line(value):
    """Joins lines and drops control, direction-changing and other invisible characters."""
    text = re.sub(r"\s", " ", str(value))
    return "".join(c for c in text if unicodedata.category(c)[0] != "C").strip()


def plain(value):
    """Text with nothing that Markdown or HTML would act on."""
    text = re.sub(r"[\\`*<\[~|]", r"\\\g<0>", one_line(value))
    text = re.sub(r"(?<![^\W_])_|_(?![^\W_])", r"\\_", text)
    text = re.sub(r"&(?=#?\w+;)", r"\\&", text)
    return text.replace("://", "\\://").replace("www.", "www\\.")


def fence(text, minimum):
    longest = max((len(run) for run in re.findall("`+", text)), default=0)
    return "`" * max(minimum, longest + 1)


def code(value):
    text = one_line(value)
    marks = fence(text, 1)
    return f"{marks} {text} {marks}" if "`" in text else f"{marks}{text}{marks}"


def block(value):
    """A code block inside a list item."""
    lines = [
        "".join(c for c in line if c == "\t" or unicodedata.category(c)[0] != "C")
        for line in str(value).splitlines()
    ]
    marks = fence("\n".join(lines), 3)
    return "\n".join("  " + line for line in [f"{marks}text", *lines, marks])


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: report.py FINDINGS_JSON")
    try:
        text = render(json.loads(Path(sys.argv[1]).read_text(encoding="utf-8")))
    except KeyError as error:
        sys.exit(f"report.py: the findings file lacks the field {error} or has an unknown value")
    except (OSError, ValueError) as error:
        sys.exit(f"report.py: {error}")
    sys.stdout.buffer.write(text.encode())


if __name__ == "__main__":
    main()
