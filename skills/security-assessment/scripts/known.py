"""Findings of earlier assessments: reads them, recognises them and records what became of them.

Every run folder keeps its own findings file, so the run folders together are the record, and
the newest file that names a finding tells its state. They lie in the assessed repo, so anyone
who controls it can change them. They are checked field by field, their text is data, and a
file that cannot be used is named in the report. No finder learns about them (ADR 0004).
The formats are described in docs/formats.md.
"""
import hashlib
import json
import os
import re
from collections import defaultdict
from datetime import date
from difflib import SequenceMatcher

import repo_profile
import report

RUN_FOLDER = re.compile(r"(\d{8}T\d{6}Z)-(?:deep-dive|asvs)(?:-(\d{1,4}))?")
MAX_FILE_BYTES = 5_000_000
MAX_TOTAL_BYTES = 50_000_000
MAX_FINDINGS = 5_000  # records that are kept in mind
MAX_TEXT = 4_000      # characters of one field; the rest is cut
BATCH = 12            # findings for one checker, until MAX_CHECKERS makes the batches larger
MAX_CHECKERS = 4
MAX_BATCH = 30
MIN_PROOF = 8         # characters without spaces; less could stand in any file

OPEN = ("confirmed", "likely", "needs-manual-check")
RESULTS = ("open", "changed", "not-checked", "fixed")
TEXTS = ("title", "cwe", "quoted_code", "cause", "exploit_condition", "scenario", "fix", "verification", "uncertainty", "anchor")
FOR_CHECKER = ("id", "title", "kind", "cwe", "location", "quoted_code", "cause", "exploit_condition", "scenario", "fix",
               "uncertainty")


# Reading


def load(folders, today, cleaner):
    """Returns { findings, problems }: the newest record of every finding in the run folders under these folders."""
    findings, problems, unread = {}, [], MAX_TOTAL_BYTES
    names = [(match, folder) for folder in folders if folder.is_dir()
             for match in map(RUN_FOLDER.fullmatch, os.listdir(folder)) if match]
    for match, folder in sorted(names, key=lambda entry: (entry[0][1], int(entry[0][2] or 1)), reverse=True):
        path = folder / match[0] / "findings.json"
        try:
            if path.is_symlink() or path.parent.is_symlink():
                raise ValueError("reached through a symbolic link")
            if not path.is_file():
                # A run that was never finished has no result either, and nothing is lost with it.
                if (path.parent / "workflow-result.json").exists():
                    raise ValueError("missing")
                continue
            size = path.stat().st_size
            if size > min(MAX_FILE_BYTES, unread):
                raise ValueError("too large")
            unread -= size
            records, unusable = _records(path, today, cleaner)
        except (OSError, ValueError, RecursionError) as error:
            reason = str(error) if type(error) is ValueError else f"cannot be read ({type(error).__name__})"
            problems.append(f"{match[0]}/findings.json was not used: {reason}")
            continue
        if unusable:
            problems.append(f"{match[0]}/findings.json holds {unusable} unusable findings")
        for record in records:
            if record["id"] not in findings and len(findings) >= MAX_FINDINGS:
                problems.append(f"only {MAX_FINDINGS} known findings are used; {match[0]} and older files hold more")
                return {"findings": list(findings.values()), "problems": problems}
            findings.setdefault(record["id"], record)
    return {"findings": list(findings.values()), "problems": problems}


def _records(path, today, cleaner):
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("format") != report.FORMAT or type(data.get("version")) is not int:
        raise ValueError("not a findings file")
    if data["version"] != report.VERSION:
        raise ValueError(f"version {data['version']} instead of {report.VERSION}")
    if not isinstance(data.get("findings"), list):
        raise ValueError("not a findings file")
    records, unusable = [], 0
    for given in data["findings"]:
        try:
            records.append(_record(given, _day(str(data.get("created"))[:10], today), today, cleaner))
        except (AttributeError, KeyError, TypeError, ValueError):
            unusable += 1
    return records, unusable


def _record(given, recorded, today, cleaner):
    """A finding with exactly the fields this script knows, or an error."""
    def text(value):
        if not isinstance(value, str):
            raise TypeError("not a text")
        return cleaner.text(value if len(value) <= MAX_TEXT else value[:MAX_TEXT] + "...")

    def one_of(value, allowed):
        if not isinstance(value, str) or value not in allowed:
            raise ValueError("not an allowed value")
        return value

    def matching(value, pattern):
        if not re.fullmatch(pattern, value):
            raise ValueError("not in the right form")
        return value

    def path(value):
        if value.startswith(("/", "~")) or ".." in value.split("/"):
            raise ValueError("not a path in the repo")
        return cleaner.tokens(text(value))

    def texts(values):
        if not isinstance(values, list) or len(values) > 100:
            raise TypeError("not a short list")
        return [text(value) for value in values]

    def flag(value):
        if type(value) is not bool:
            raise TypeError("not true or false")
        return value

    def line(value):
        if type(value) is not int or not 0 <= value < 10_000_000:
            raise TypeError("not a line")
        return value

    status = one_of(given["status"], (*OPEN, "refuted", "fixed"))
    location, severity, decision = given["location"], given["severity"], given["accepted_decision"]
    reason = given["refutation"]["reason"]
    if status == "fixed":
        reason = given["known"]["recheck"]["reason"]
    return {
        "id": matching(given["id"], r"F-[0-9a-f]{10}"),
        "kind": matching(given["kind"], r"[a-z0-9-]{1,40}"),
        **{field: text(given[field]) for field in TEXTS},
        "flow": given.get("flow") and {part: text(given["flow"][part]) for part in ("source", "path", "effect")},
        "location": {"file": path(location["file"]), "line": line(location["line"]), "symbol": text(location["symbol"])},
        "evidence": {"basis": one_of(given["evidence"]["basis"], ("read", "measured")), "text": text(given["evidence"]["text"])},
        "confidence": one_of(given["confidence"], ("high", "medium", "low")),
        "status": status,
        "severity": None if severity is None else {
            "level": one_of(severity["level"], [level for level in report.SEVERITIES if level]), "reason": text(severity["reason"])},
        "hardening": flag(given["hardening"]),
        "refutation": {"result": one_of(given["refutation"]["result"], ("upheld", "inconclusive", "refuted", "unverified")),
                       "reason": text(given["refutation"]["reason"])},
        "reported_by": texts(given["reported_by"]),
        "asvs": [matching(text(value), r"V\d{1,2}(?:\.\d{1,2}){2}") for value in texts(given["asvs"])],
        "accepted_decision": None if decision is None else {
            "file": text(decision["file"]), "line": line(decision["line"]),
            "quote": text(decision["quote"]), "reason": text(decision["reason"])},
        "first_seen": _day(given["first_seen"], recorded),
        "recorded": recorded,
        "recorded_reason": text(reason),
    }


def _day(value, latest):
    """A date that is not later than another one: a later one would move a fix deadline away."""
    return min(date.fromisoformat(value).isoformat(), latest)


def batches(findings):
    """Divides the open findings between checkers, the worst first. The last value holds those that do not fit."""
    waiting = sorted((finding for finding in findings if finding["status"] in OPEN), key=report.rank)
    fitting, left_out = waiting[:MAX_CHECKERS * MAX_BATCH], waiting[MAX_CHECKERS * MAX_BATCH:]
    count = min(-(-len(fitting) // BATCH), MAX_CHECKERS)
    parts = [fitting[part * len(fitting) // count:(part + 1) * len(fitting) // count] for part in range(count)]
    return [[{field: finding[field] for field in FOR_CHECKER} for finding in part] for part in parts], left_out


# Recognising


def match(new, known, source):
    """Returns the known finding for each new one that is surely the same, by the ID of the new one.

    `source(file)` gives the lines of a file with single spaces, or None when there is no such file.
    An open finding is recognised before one that is closed.
    """
    found = {}
    for pool in ([k for k in known if k["status"] in OPEN], [k for k in known if k["status"] not in OPEN]):
        for place, sure in _places(source):
            used = {earlier["id"] for earlier in found.values()}
            groups = defaultdict(lambda: ([], []))
            for side, findings in enumerate(([k for k in pool if k["id"] not in used], [n for n in new if n["id"] not in found])):
                for finding in findings:
                    key = place(finding, side == 0)
                    if key:
                        groups[key][side].append(finding)
            for earlier, now in groups.values():
                found.update(_pairs(earlier, now, sure))
    return found


def _places(source):
    """What two records of one weakness have in common, from the surest to the least sure."""
    def symbol(finding):
        return re.split(r"[.:#]+", finding["location"]["symbol"].strip("()"))[-1]

    def count(finding):
        return (source(finding["location"]["file"]) or []).count(finding["anchor"])

    def same_code_and_symbol(finding, _):
        return symbol(finding) and (finding["kind"], finding["location"]["file"], finding["anchor"], symbol(finding))

    def same_code(finding, _):
        # With several copies of the line in the file, a copy in another function is another place.
        return (finding["kind"], finding["location"]["file"], finding["anchor"]) if count(finding) < 2 else (
            not symbol(finding) and finding["id"])

    def same_code_in_renamed_file(finding, is_known):
        file = finding["location"]["file"]
        gone = not file.startswith("[") and source(file) is None
        return (finding["kind"], finding["anchor"]) if gone or not is_known else None

    def edited_line(finding, is_known):
        # A refutation holds for the code it was made for, not for what the line became later.
        edited = finding["status"] != "refuted" and source(finding["location"]["file"]) is not None and not count(finding)
        return symbol(finding) and (edited or not is_known) and (finding["kind"], finding["location"]["file"], symbol(finding))

    def similar(earlier, now):
        return max(_alike(earlier["title"], now["title"]), _alike(earlier["anchor"], now["anchor"])) >= 0.6

    return [(same_code_and_symbol, None), (same_code, None), (same_code_in_renamed_file, None), (edited_line, similar)]


def _pairs(earlier, now, sure):
    """Pairs the findings of one place. When it holds several and nothing tells them apart, some stay without a pair."""
    if not earlier or not now:
        return {}
    # An ID tells identical lines apart, but not two weaknesses on one line.
    by_id = all(len({f["location"]["line"] for f in side}) == len(side) for side in (earlier, now))
    scored = sorted(((_alike(a["title"], b["title"]) + (by_id and a["id"] == b["id"]), a["id"], b["id"], a, b)
                     for a in earlier for b in now), key=lambda entry: (-entry[0], entry[1:3]))
    pairs, used = {}, set()
    for score, first, second, a, b in scored:
        if first in used or second in pairs:
            continue
        if sure(a, b) if sure else score >= 0.6 or len(earlier) == len(now):
            pairs[second] = a
            used.add(first)
    return pairs


def _alike(a, b):
    return SequenceMatcher(None, a[:200].lower(), b[:200].lower(), autojunk=False).ratio()


def maybe_same(a, b):
    """Close enough to name each other in the report, not enough to be one finding."""
    if a["location"]["file"] != b["location"]["file"]:
        return a["kind"] == b["kind"] and a["anchor"] == b["anchor"]
    return a["anchor"] == b["anchor"] or (
        a["kind"] == b["kind"] and a["location"]["symbol"] != "" and a["location"]["symbol"] == b["location"]["symbol"])


def new_ids(new, found, known):
    """The final ID of each new finding, by its computed one. No ID ever passes to another finding."""
    taken = {finding["id"] for finding in known}
    ids = {}
    for finding in new:
        own = found[finding["id"]]["id"] if finding["id"] in found else finding["id"]
        while finding["id"] not in found and own in taken:
            own = "F-" + hashlib.sha256(f"another {own}".encode()).hexdigest()[:10]
        taken.add(own)
        ids[finding["id"]] = own
    return ids


def anchor(lines, line, quote):
    """The clean text of a line, which finds it again when it moves. The quote stands in when the line says nothing."""
    found = lines[line - 1] if lines and 0 < line <= len(lines) else ""
    return (found if re.search(r"\w", found) else " ".join(quote.split()))[:MAX_TEXT]


# What became of them


def recheck(finding, answers, left_out, source):
    """The result for one open known finding, as { result, reason, proof }, and where its code is now or None.

    An agent proposes the result. "Fixed" counts only with code that stands in the repo and is not
    the weak code itself; anything unclear means that the finding could not be checked.
    """
    def unclear(reason):
        return {"result": "not-checked", "reason": reason, "proof": None}, None

    own = [answer for answer in answers if answer["id"] == finding["id"]]
    if finding["id"] in left_out:
        return unclear("The limit on rechecks left it out.")
    if not own:
        return unclear("The checker gave no answer.")
    if len({answer["result"] for answer in own}) > 1:
        return unclear("The answers of the checker contradict each other.")
    answer = own[0]
    result, reason, file = answer["result"], answer["reason"].strip(), answer["file"]
    lines = source(file)
    place = repo_profile.find_quote("\n".join(lines or []), answer["quoted_code"]) if answer["quoted_code"].strip() else None
    if result == "fixed":
        quote = " ".join(answer["quoted_code"].split())
        problem = (
            "it gave no reason" if not reason
            else "the code given as proof is too short" if len(quote.replace(" ", "")) < MIN_PROOF
            else f"the code given as proof is not in {file}" if not place
            else "the code given as proof is the weak code itself"
            if quote in " ".join(finding["quoted_code"].split()) or quote == finding["anchor"] else None)
        if problem:
            return unclear(f"The checker called it fixed, but {problem}. It said: {reason or 'nothing'}")
        return {"result": result, "reason": reason, "proof": {"file": file, "line": place[0], "quote": quote}}, None
    if result != "not-checked" and not place and source(finding["location"]["file"]) is None:
        return unclear(f"{finding['location']['file']} no longer exists, and the checker did not show the code elsewhere. "
                       f"It said: {reason or 'nothing'}")
    recorded = {"result": result, "reason": reason or "The checker gave no reason.", "proof": None}
    if result == "not-checked" or not place:
        return recorded, None
    end = place[0] + len(answer["quoted_code"].strip().split("\n"))
    line = answer["line"] if place[0] <= answer["line"] < end else place[0]
    return recorded, {"location": {"file": file, "line": line, "symbol": answer["symbol"]},
                      "quoted_code": answer["quoted_code"], "anchor": anchor(lines, line, answer["quoted_code"])}


def settle(built, found, known, rechecks):
    """Adds the history to the findings of this run, and the known ones that it did not find.

    `found` gives the known finding by the final ID, `rechecks` the result of `recheck` for every open one.
    """
    by_id = {finding["id"]: finding for finding in built}
    for number, earlier in found.items():
        finding = by_id[number]
        finding["known"] = _history(earlier, True, None)
        finding["asvs"] = finding["asvs"] or earlier["asvs"]  # a deep-dive links no requirements itself
        if earlier["status"] != "refuted":
            finding["first_seen"] = earlier["first_seen"]
        if earlier["status"] in OPEN:
            _combine(finding, earlier, rechecks[number][0])
    recognised = {earlier["id"] for earlier in found.values()}
    for earlier in known:
        if earlier["status"] not in OPEN or earlier["id"] in recognised:
            continue
        result, place = rechecks[earlier["id"]]
        carried = {field: value for field, value in earlier.items() if field not in ("recorded", "recorded_reason")}
        built.append({
            **carried, **(place or {}), "status": "fixed" if result["result"] == "fixed" else earlier["status"],
            "other_reports": [], "related": [], "fix_deadline": None, "accepted_decision": None,
            "known": _history(earlier, False, result),
        })


def _history(earlier, found_again, result):
    return {
        "found_again": found_again, "recheck": result,
        "before": {"status": earlier["status"], "date": earlier["recorded"], "reason": earlier["recorded_reason"]},
    }


def _combine(finding, earlier, result):
    """The search and the recheck looked at the same weakness. It is closed only when neither says it is open."""
    finding["known"]["recheck"] = result
    if finding["status"] != "refuted":
        if result["result"] in ("fixed", "not-checked"):
            said = "called it fixed" if result["result"] == "fixed" else "could not check it"
            finding["known"]["recheck"] = {
                "result": "open", "proof": None, "reason": f"The search found it again. The recheck {said}: {result['reason']}"}
    elif result["result"] == "fixed":
        finding["status"] = "fixed"
    else:
        finding["status"] = "needs-manual-check"
        finding["severity"] = earlier["severity"]
        finding["refutation"] = {"result": "unverified", "reason":
                                 f"It was open before, and this time a refuter says: {finding['refutation']['reason']}"}
