"""The verdicts on the requirements of the OWASP ASVS: which ones there are, who judges them, and what counts.

An agent judges each requirement, and the rules here decide what of it stands. Every requirement of
the level is a row of the matrix. A row that lacks what its verdict needs becomes `manual`, never a
pass. The formats are described in docs/formats.md.
"""
import csv
import io
import json
import re
from collections import Counter, defaultdict
from functools import lru_cache
from pathlib import Path

import inventory
import known
import repo_profile
import report

FILE = Path(__file__).resolve().parent.parent / "data" / "asvs" / "OWASP_Application_Security_Verification_Standard_5.0.0_en.json"
ATTRIBUTION = ("Requirement texts: OWASP Application Security Verification Standard {version}, © 2008-2025 The OWASP Foundation, "
               "licensed under CC BY-SA 4.0 (https://creativecommons.org/licenses/by-sa/4.0/), unchanged. "
               "Source: https://github.com/OWASP/ASVS/releases/tag/v5.0.0_release")
LEVELS = (1, 2, 3)

SHARE = 25          # requirements that one verifier can look up in the code with care
MAX_RETRIES = 2     # verifiers for what the first ones left without a verdict
# The check of passes and of what does not apply. A pass is one in SAMPLE, within the limits.
SAMPLE, LEAST_PASSES, MOST_PASSES, CHECKS_FOR_ONE, MAX_CHECKERS = 4, 10, 40, 25, 3
MIN_REASON = 20     # characters; less names nothing in particular

# Chapters that concern the same code stand next to each other, so that a share stays in one part of the application.
ORDER = ("V1", "V5", "V2", "V15", "V16", "V3", "V4", "V17", "V8", "V6", "V7", "V9", "V10", "V11", "V12", "V13", "V14")

# Sections that need something not every application has. Only these can be ruled out as a whole. In our own words.
CONDITIONS = {
    "V1.4": "Some of the code is written in a language without memory safety, such as C, C++ or unsafe Rust.",
    "V3.1": "A browser shows pages of the application.",
    "V3.2": "A browser shows pages of the application.",
    "V3.3": "The application sets cookies.",
    "V3.6": "A browser shows pages of the application.",
    "V3.7": "A browser shows pages of the application.",
    "V4.3": "The application offers GraphQL.",
    "V4.4": "The application uses WebSocket.",
    "V5.1": "The application accepts files.",
    "V5.2": "The application accepts files.",
    "V5.3": "The application stores files that it got from outside, or opens files under names that depend on input.",
    "V5.4": "The application offers files for download.",
    "V6.1": "People or systems sign in to the application, in whatever way.",
    "V6.2": "The application, or a component that it operates, checks passwords.",
    "V6.3": "People or systems sign in to the application, in whatever way.",
    "V6.4": "The application manages means of signing in, such as passwords, codes or keys, also their recovery.",
    "V6.5": "The application uses one-time codes, recovery codes or another second factor.",
    "V6.6": "The application sends codes or requests over another channel, such as SMS, phone, e-mail or push.",
    "V6.7": "People sign in with a cryptographic key, such as a passkey, smart card or certificate.",
    "V6.8": "People sign in through an identity provider.",
    "V7.1": "The application keeps people signed in, with a session or a token.",
    "V7.2": "The application keeps people signed in, with a session or a token.",
    "V7.3": "The application keeps people signed in, with a session or a token.",
    "V7.4": "The application keeps people signed in, with a session or a token.",
    "V7.5": "The application keeps people signed in, with a session or a token.",
    "V7.6": "People sign in through an identity provider.",
    "V9.1": "The application issues or accepts tokens that carry their own content, such as JWT or SAML.",
    "V9.2": "The application issues or accepts tokens that carry their own content, such as JWT or SAML.",
    "V10.1": "The application takes part in OAuth or OpenID Connect, in any role.",
    "V10.2": "The application is an OAuth client.",
    "V10.3": "The application accepts OAuth access tokens at an API.",
    "V10.4": "The application is an OAuth authorization server, or operates one.",
    "V10.5": "The application signs people in with OpenID Connect.",
    "V10.6": "The application is an OpenID provider, or operates one.",
    "V10.7": "The application is an OAuth authorization server, or operates one.",
    "V11.6": "The application uses public key cryptography, for keys, signatures or key exchange.",
    "V12.3": "The application talks to other services, a database or a cache included.",
    "V14.3": "The application has a part that runs in a browser or on the device of its user.",
    "V17.1": "The application operates a TURN server.",
    "V17.2": "The application operates a media server for WebRTC.",
    "V17.3": "The application operates a signaling server for WebRTC.",
}


@lru_cache(maxsize=None)
def standard():
    return json.loads(FILE.read_text(encoding="utf-8"))


def attribution():
    return ATTRIBUTION.format(version=standard()["Version"])


def sections(level):
    """The sections with the requirements up to this level, chapters that belong together next to each other."""
    chapters = sorted(standard()["Requirements"], key=lambda chapter: ORDER.index(chapter["Shortcode"]))
    listed = [{
        "id": section["Shortcode"], "name": section["Name"], "chapter": chapter["Shortcode"], "chapter_name": chapter["Name"],
        "condition": CONDITIONS.get(section["Shortcode"]),
        "requirements": [{"id": entry["Shortcode"], "level": int(entry["L"]), "text": entry["Description"]}
                         for entry in section["Items"] if int(entry["L"]) <= level],
    } for chapter in chapters for section in chapter["Items"]]
    return [section for section in listed if section["requirements"]]


def divide(level):
    """The shares of the verifiers. A section is never split, and a chapter only when it does not fit."""
    parts = [[]]

    def size(some):
        return sum(len(section["requirements"]) for section in some)

    everything, start = sections(level), 0
    while start < len(everything):
        chapter = [section for section in everything if section["chapter"] == everything[start]["chapter"]]
        start += len(chapter)
        if parts[-1] and size(parts[-1]) + size(chapter) > SHARE and size(parts[-1]) >= SHARE // 2:
            parts.append([])
        for section in chapter:
            if parts[-1] and size(parts[-1]) + size([section]) > SHARE:
                parts.append([])
            parts[-1].append(section)
    return [{"id": f"verifier-{number}", "sections": part} for number, part in enumerate(parts, 1)]


def share_file(share):
    return {"id": share["id"], "attribution": attribution(), "sections": share["sections"]}


def arguments(level, came_from, shares):
    """What the workflow needs to know. The texts of the requirements are in the files of the shares."""
    return {
        "level": level, "level_from": came_from, "version": standard()["Version"], "share": SHARE, "retries": MAX_RETRIES,
        "verifiers": [{"id": share["id"], "chapters": list(dict.fromkeys(f"{s['chapter']} {s['chapter_name']}" for s in share["sections"])),
                       "requirements": [entry["id"] for section in share["sections"] for entry in section["requirements"]]} for share in shares],
        "sample": {"one_in": SAMPLE, "least": LEAST_PASSES, "most": MOST_PASSES, "batch": CHECKS_FOR_ONE, "checkers": MAX_CHECKERS},
    }


# The matrix


def build(result, level, came_from, findings, source):
    """The `asvs` part of the findings file, and the gaps.

    `result` is what the workflow returned: { rows, absent, checks }. `findings` carry the requirements they
    concern in `asvs`. `source(file)` gives the clean lines of a file, or None when there is no such file.
    """
    gaps = []
    everything = sections(level)
    given = defaultdict(list)
    for answer in result["rows"]:
        given[answer["id"]].append(answer)
    # Of two results for one verdict, the one that defeats it counts.
    checks = {check["ref"]: check for check in sorted(result["checks"], key=lambda check: check["result"] != "holds")}
    absent, refused = _absent(result["absent"], everything, checks)
    linked = defaultdict(list)
    for finding in findings:
        for requirement in finding["asvs"]:
            linked[requirement].append(finding)
    repeated = _repeated(entry for answers in given.values() for entry in answers if entry["verdict"] == "not-applicable")

    rows = []
    for section in everything:
        for requirement in section["requirements"]:
            own, out = given[requirement["id"]], absent.get(section["id"])
            row = {"id": requirement["id"], "level": requirement["level"], "chapter": section["chapter"], "section": section["id"],
                   "text": requirement["text"], "verdict": "manual", "reason": "", "evidence": [], "findings": [], "check": None, "proposed": None}
            own_answer = [answer for answer in own if answer["verdict"] != "not-applicable"] if out else own
            if own_answer:
                _judge(row, own_answer, linked[requirement["id"]], checks.get(requirement["id"]), repeated, source)
            elif out:
                row["verdict"], row["reason"], row["check"] = "not-applicable", f"See section {section['id']}.", out["check"]
                _with_findings(row, linked[requirement["id"]])
            elif section["id"] in refused:
                row["proposed"] = "not-applicable"
                row["reason"] = f"The section was ruled out, but {refused[section['id']]}"
            else:
                row["reason"] = "Not assessed: no agent gave a verdict."
            rows.append(row)
    rows.sort(key=lambda row: [int(part) for part in row["id"][1:].split(".")])

    missing = sum(row["reason"].startswith("Not assessed") for row in rows)
    if missing:
        gaps.append(f"{missing} of {len(rows)} requirements were not assessed")
    changed = Counter(row["proposed"] for row in rows if row["proposed"])
    if changed:
        gaps.append("the verdict of an agent did not stand and became manual: " + ", ".join(f"{verdict} {count}" for verdict, count in sorted(changed.items())))
    unknown = {answer["id"] for answer in result["rows"]} - {row["id"] for row in rows}
    if unknown:
        gaps.append(f"verdicts on {len(unknown)} unknown requirements were left out")
    return {
        "version": 1, "standard": "OWASP Application Security Verification Standard", "standard_version": standard()["Version"],
        "attribution": attribution(), "level": level, "level_from": came_from,
        "chapters": {section["chapter"]: section["chapter_name"] for section in sorted(everything, key=lambda s: int(s["chapter"][1:]))},
        "absent": [entry for _, entry in sorted(absent.items(), key=lambda pair: [int(part) for part in pair[0][1:].split(".")])],
        "requirements": rows,
    }, [{"phase": "Requirements", "detail": detail} for detail in gaps]


def _judge(row, answers, findings, check, repeated, source):
    """Fills a row from the answers of its verifier. What does not hold becomes `manual`, with what was said."""
    answer = answers[0]
    verdict, reason = answer["verdict"], " ".join(answer["reason"].split())
    evidence, wrong = _evidence(answer["evidence"], source)
    row.update(verdict=verdict, reason=reason, evidence=evidence)
    problem = None
    if len({other["verdict"] for other in answers}) > 1:
        problem = "the verdicts contradict each other: " + ", ".join(sorted({other["verdict"] for other in answers}))
    elif not reason:
        problem = "it came without a reason"
    elif verdict == "pass" and not evidence:
        problem = "it came without evidence" if not answer["evidence"] else f"its evidence is not in the code ({'; '.join(wrong)})"
    elif verdict == "not-applicable" and len(reason) < MIN_REASON:
        problem = "its reason names nothing specific"
    elif verdict == "not-applicable" and repeated[_plain(reason)] > 1:
        problem = f"the same reason was given for {repeated[_plain(reason)]} requirements"
    if check and verdict in ("pass", "not-applicable"):
        row["check"] = {"result": check["result"], "reason": check["reason"]}
        if check["result"] != "holds" and not problem:
            problem = f"a second agent {'disagreed' if check['result'] == 'does-not-hold' else 'could not confirm it'}: {check['reason']}"
    if problem:
        _manual(row, problem)
    _with_findings(row, findings)


def _with_findings(row, findings):
    """Links the findings, and compares the verdict with them."""
    is_open = [finding for finding in findings if finding["status"] in known.OPEN]
    row["findings"] = [finding["id"] for finding in sorted(is_open, key=report.rank)]
    if row["verdict"] in ("fail", "partial"):
        if any(finding["status"] != "needs-manual-check" for finding in is_open):
            return
        refuted = [finding for finding in findings if finding["status"] == "refuted"]
        _manual(row, "its finding needs a manual check" if is_open
                else f"its finding {refuted[0]['id']} was refuted: {refuted[0]['refutation']['reason']}" if refuted
                else "no finding describes what is wrong")
    elif is_open and row["verdict"] in ("pass", "not-applicable"):
        _manual(row, f"an open finding concerns it: {', '.join(row['findings'])}")


def _manual(row, problem):
    said = f" It said: {row['reason']}" if row["reason"] else ""
    row["proposed"], row["verdict"] = row["verdict"], "manual"
    row["reason"] = f"An agent judged {row['proposed']}, but {problem}.{said}"


def _evidence(given, source):
    """The places that really hold the quoted code, and what is wrong with the others."""
    good, wrong = [], []
    for entry in given:
        file, line, quote = entry["file"], entry["line"], entry["quote"]
        lines = source(file)
        if lines is None or file == inventory.ASSESSMENTS or file.startswith(f"{inventory.ASSESSMENTS}/"):
            wrong.append(f"{file or 'no file'} is no file of the repo")
        elif len(re.sub(r"\s", "", quote)) < known.MIN_PROOF:
            wrong.append(f"the quote from {file} is too short")
        else:
            # At the line that the agent named, or else where the quote stands first.
            there = repo_profile.find_quote("\n".join(lines[line - 1:]), quote) if 0 < line <= len(lines) else None
            found = (line, there[1]) if there and there[0] == 1 else repo_profile.find_quote("\n".join(lines), quote)
            if found:
                good.append({"file": file, "line": found[0], "quote": found[1]})
            else:
                wrong.append(f"the quote is not in {file}")
    return good, wrong


def _absent(claims, everything, checks):
    """Sections that do not apply as a whole, by ID, and why the others do not count."""
    by_id = {section["id"]: section for section in everything}
    claims = [{**claim, "reason": " ".join(claim["reason"].split())} for claim in claims if claim["section"] in by_id]
    chapters = defaultdict(set)
    for claim in claims:
        chapters[_plain(claim["reason"])].add(by_id[claim["section"]]["chapter"])
    absent, refused = {}, {}
    for claim in claims:
        section, check = by_id[claim["section"]], checks.get(claim["section"])
        problem = (
            "it applies to every application." if not section["condition"]
            else "without a specific reason." if len(claim["reason"]) < MIN_REASON
            # Sections of one chapter can share a fact. The same sentence for other chapters is a guess.
            else "with the same reason as sections of other chapters." if len(chapters[_plain(claim["reason"])]) > 1
            else f"a second agent did not confirm that: {check['reason']}" if check and check["result"] != "holds" else None)
        if problem:
            refused[section["id"]] = f"{problem} The reason was: {claim['reason'] or 'none'}"
        else:
            absent[section["id"]] = {
                "section": section["id"], "name": section["name"], "condition": section["condition"], "reason": claim["reason"],
                "check": check and {"result": check["result"], "reason": check["reason"]}}
    return absent, refused


def _repeated(answers):
    return Counter({reason: len(ids) for reason, ids in _by_reason(answers).items()})


def _by_reason(answers):
    ids = defaultdict(set)
    for answer in answers:
        ids[_plain(answer["reason"])].add(answer["id"])
    return ids


def _plain(reason):
    """A sentence without what differs only on the surface: numbers of requirements, signs and case."""
    return " ".join(re.findall(r"[^\W\d_]+", re.sub(r"\bV\d+(?:\.\d+)*\b", " ", reason).lower()))


# CSV


COLUMNS = ("requirement", "level", "chapter", "section", "text", "verdict", "reason", "evidence", "findings", "second_check", "source")


def to_csv(matrix):
    """One line for each requirement. Any program that opens it can show it, and none has to run what it says."""
    out = io.StringIO()
    writer = csv.writer(out, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    writer.writerow(COLUMNS)
    by_section = {entry["section"]: entry for entry in matrix["absent"]}
    for row in matrix["requirements"]:
        out_of_scope = by_section.get(row["section"]) if row["verdict"] == "not-applicable" and row["reason"].startswith("See section") else None
        writer.writerow([cell(value) for value in (
            row["id"], row["level"], f"{row['chapter']} {matrix['chapters'][row['chapter']]}", row["section"], row["text"], row["verdict"],
            f"{row['reason']} {out_of_scope['reason']}" if out_of_scope else row["reason"],
            "; ".join(f"{entry['file']}:{entry['line']}" for entry in row["evidence"]), " ".join(row["findings"]),
            row["check"]["result"] if row["check"] else "", matrix["attribution"])])
    return out.getvalue()


def cell(value):
    """Text on one line that a spreadsheet does not take for a formula."""
    text = report.one_line(value)
    return f"'{text}" if text.startswith(("=", "+", "-", "@", "|", "%", "＝", "＋", "－", "＠")) else text
