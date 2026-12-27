"""External scanners: which are installed, which suit the repo, and what they report.

Nothing here installs anything, and a scanner only runs when the user agreed to it. It works on
a copy without the repo's own scanner settings and ignore files, so that the repo can neither
hide something from it nor make it run code. What it reports is a lead: a claim that a finder
checks in the code. The formats follow the official documentation of each scanner; its output is
checked like any other text that others control. See docs/formats.md.
"""
import hashlib
import json
import posixpath
import re
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import inventory
import programs

SECONDS = 240       # for one scanner; they run side by side
MAX_LEADS = 300     # of one scanner
MAX_TEXT = 500
MAX_PROJECTS = 20   # folders with a lock file that npm audit and pip-audit look at
KIND = "scanner-lead"
CODE_BYTES, MANIFEST_BYTES = 1_000_000, 20_000_000
ADVISORY = re.compile(r"(?:CVE-\d{4}-\d{4,7}|GHSA(?:-[0-9a-z]{4}){3}|(?:PYSEC|GO|RUSTSEC|MAL|OSV|GMS)-\d{4}-\d{1,7})")

SEMGREP_FILES = re.compile(r"\.(?:py|jsx?|tsx?|mjs|cjs|java|go|rb|php|cs|kts?|scala|rs|c|h|cc|cpp|hpp|swift|sh|bash|tf|ya?ml|html?)\Z|dockerfile\Z")
LANGUAGES = {
    ".py": "Python", ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript", ".ts": "TypeScript",
    ".tsx": "TypeScript", ".java": "Java", ".go": "Go", ".rb": "Ruby", ".php": "PHP", ".cs": "C#", ".kt": "Kotlin", ".kts": "Kotlin",
    ".scala": "Scala", ".rs": "Rust", ".c": "C", ".cc": "C++", ".cpp": "C++", ".swift": "Swift",
}
NPM_LOCK = r"(?:package-lock|npm-shrinkwrap)\.json"
REQUIREMENTS = r"requirements\.txt"
# Files that name exact versions, which is what a scanner of dependencies needs.
LOCK_FILES = re.compile(
    rf"(?:^|/)(?:{NPM_LOCK}|yarn\.lock|pnpm-lock\.yaml|bun\.lock|{REQUIREMENTS}|poetry\.lock|pipfile\.lock|uv\.lock|pylock\.toml"
    r"|go\.mod|cargo\.lock|gemfile\.lock|composer\.lock|pom\.xml|gradle\.lockfile|packages\.lock\.json|mix\.lock|pubspec\.lock)\Z")
# Settings with which a repo could hide something from a scanner. They are left out of its copy, and named in the report.
OWN_SETTINGS = {name: re.compile(rf"(?:^|/)(?:{pattern})\Z") for name, pattern in {
    "semgrep": r"\.semgrep/.*|\.semgrepignore|\.?semgrep\.ya?ml|\.gitignore",
    "gitleaks": r"\.gitleaks\.toml|\.gitleaksignore",
    "trivy": r"\.trivyignore(?:\.ya?ml)?|trivy(?:-secret)?\.ya?ml",
    "osv-scanner": r"osv-scanner\.toml",
    "pip-audit": r"pip\.conf",
    "npm-audit": r"\.npmrc",
}.items()}

# Which perspective checks a lead, by the CWE that the rule names.
PERSPECTIVE_BY_CWE = {cwe: perspective for perspective, cwes in {
    "authorization": (269, 276, 284, 285, 287, 288, 290, 294, 306, 307, 345, 346, 352, 384, 425, 566, 613, 639, 732, 862, 863, 942),
    "resource-exhaustion": (400, 407, 409, 674, 770, 776, 789, 835, 1333),
    "secrets": (200, 209, 256, 259, 295, 311, 312, 319, 321, 326, 327, 328, 329, 330, 331, 338, 347, 359, 522, 532, 614, 759, 760,
                798, 916, 1004),
    "supply-chain": (353, 426, 427, 494, 506, 829, 1104, 1357, 1395),
    "ai": (1427,),
}.items() for cwe in cwes}
DELIVERY = re.compile(r"(?:^|/)\.github/|(?:^|/)[^/]*(?:docker|container)file[^/]*\Z|compose[^/]*\.ya?ml\Z|\.gitlab-ci\.yml\Z")


# What each scanner is, and what the user has to know before it runs


SCANNERS = {
    "semgrep": {
        "title": "Semgrep", "program": "semgrep", "finds": "code",
        "network": "Downloads its rules from semgrep.dev. No code is sent, and usage metrics are turned off.",
        "install": "https://semgrep.dev/docs/getting-started/quickstart (pipx install semgrep)",
    },
    "gitleaks": {
        "title": "Gitleaks", "program": "gitleaks", "finds": "secrets",
        "network": "None.",
        "install": "https://github.com/gitleaks/gitleaks#installing",
    },
    "trivy": {
        "title": "Trivy", "program": "trivy", "finds": "dependencies",
        "network": "Downloads its vulnerability database from a container registry (mirror.gcr.io or ghcr.io). No dependency names are sent.",
        "install": "https://trivy.dev/docs/latest/getting-started/installation/",
    },
    "osv-scanner": {
        "title": "OSV-Scanner", "program": "osv-scanner", "finds": "dependencies",
        "network": "Sends the names and versions of all dependencies to api.osv.dev, those of private packages included.",
        "install": "https://google.github.io/osv-scanner/installation/",
    },
    "pip-audit": {
        "title": "pip-audit", "program": "pip-audit", "finds": "dependencies",
        "network": "Sends the names and versions of the Python dependencies to pypi.org, those of private packages included.",
        "install": "https://github.com/pypa/pip-audit#installation (python -m pip install pip-audit)",
    },
    "npm-audit": {
        "title": "npm audit", "program": "npm", "finds": "dependencies",
        "network": "Sends the names and versions of all npm dependencies, those of private packages included, "
                   "to the registry in your own npm settings, by default registry.npmjs.org.",
        "install": "https://docs.npmjs.com/downloading-and-installing-node-js-and-npm",
    },
}


def survey(repo, files):
    """The scanners that suit the repo: { name, title, installed, suggested, reason, network, install }.

    A missing one is suggested only when no installed scanner does its work.
    """
    locks = [file for file in files if LOCK_FILES.search(file.lower())]
    languages = Counter(LANGUAGES[ending] for ending in (Path(file).suffix.lower() for file in files) if ending in LANGUAGES)
    named = ", ".join(language for language, _ in languages.most_common(4))
    kinds = ", ".join(sorted({posixpath.basename(file).lower() for file in locks})[:5])
    of_npm = [file for file in locks if re.search(NPM_LOCK + r"\Z", file.lower())]
    of_pip = [file for file in locks if re.search(REQUIREMENTS + r"\Z", file.lower())]
    reasons = {
        "semgrep": languages and f"finds known dangerous patterns in {named}",
        "gitleaks": files and "finds secrets by the formats of many services, in every file",
        "trivy": locks and f"knows which dependency versions have published vulnerabilities; the repo has {kinds}",
        "osv-scanner": locks and f"knows which dependency versions have published vulnerabilities; the repo has {kinds}",
        "pip-audit": of_pip and "knows the published vulnerabilities of Python packages; the repo has requirements.txt",
        "npm-audit": of_npm and "knows the published vulnerabilities of npm packages; the repo has a package-lock.json",
    }
    installed = {name for name, scanner in SCANNERS.items() if reasons[name] and programs.find(scanner["program"], repo)}
    covered = set(locks) if installed & {"trivy", "osv-scanner"} else (
        set(of_npm if "npm-audit" in installed else []) | set(of_pip if "pip-audit" in installed else []))
    missing_work = {"semgrep": True, "gitleaks": True, "trivy": bool(set(locks) - covered)}
    return [{
        "name": name, "title": scanner["title"], "installed": name in installed,
        "suggested": name not in installed and missing_work.get(name, False),
        "reason": reasons[name], "network": scanner["network"], "install": scanner["install"],
    } for name, scanner in SCANNERS.items() if reasons[name]]


# Running


def run(repo, names, files, cleaner):
    """Runs scanners side by side. Returns the leads, and what became of each scanner."""
    with ThreadPoolExecutor(max_workers=len(names) or 1) as pool:
        scans = list(pool.map(lambda name: _scan(repo, name, files), names))
    leads, record, known = [], {}, set(files)
    for scan in scans:
        found = [lead for lead in scan.leads if lead["file"] in known]
        if len(found) > MAX_LEADS:
            scan.problems.append(f"only the first {MAX_LEADS} of {len(found)} results are used")
        leads += found[:MAX_LEADS]
        record[scan.name] = {
            "status": "failed" if scan.failed and not found else "used", "results": min(len(found), MAX_LEADS),
            "problems": [cleaner.text(problem) for problem in scan.problems],
            "settings_left_out": [cleaner.tokens(file) for file in files if OWN_SETTINGS[scan.name].search(file)][:10],
        }
    return _as_items(_joined(leads), repo, cleaner), record


def _scan(repo, name, files):
    if SCANNERS[name]["finds"] == "dependencies":
        given, max_bytes = [file for file in files if _is_manifest(file)], MANIFEST_BYTES
    else:
        given, max_bytes = [file for file in files if not OWN_SETTINGS[name].search(file)], CODE_BYTES
    with tempfile.TemporaryDirectory(prefix="scan-") as folder:
        scan = Scan(name, repo, Path(folder).resolve())
        left_out = programs.copy(repo, given, scan.copy, max_bytes)
        try:
            for lead in SCAN[name](scan):
                scan.leads.append(lead)
        except (AttributeError, KeyError, TypeError, ValueError, RecursionError, IndexError):
            scan.fail("its output is not in the expected form")
    if left_out:
        scan.problems.append(f"{len(left_out)} files were too large or too many for it")
    return scan


def _is_manifest(file):
    return bool(LOCK_FILES.search(file.lower()) or posixpath.basename(file) == "package.json")


class Scan:
    """One run of a scanner over the copy of the repo. `own` is an empty folder for its settings."""

    def __init__(self, name, repo, folder):
        self.name, self.repo = name, repo
        self.program = programs.find(SCANNERS[name]["program"], repo)
        self.copy, self.own = folder / "repo", folder / "own"
        self.copy.mkdir()
        self.own.mkdir()
        self.leads, self.problems, self.failed = [], [], False

    def fail(self, problem):
        self.failed = True
        self.problems.append(problem)

    def json(self, *arguments, codes=(0, 1), cwd=None, env=None, report=None):
        """The JSON that the scanner prints, or writes to the file `report`. None after a failure."""
        outcome = programs.run([self.program, *arguments], cwd or self.copy, programs.environment(self.repo, **env or {}), SECONDS)
        problem = outcome.problem
        if not problem and outcome.code not in codes:
            last = outcome.stderr.strip().split("\n")[-1][:200]
            problem = f"it ended with code {outcome.code}" + (f": {last}" if last else "")
        if not problem:
            try:
                return json.loads(report.read_bytes() if report else outcome.stdout)
            except (OSError, ValueError, RecursionError):
                problem = "its output is not JSON"
        self.fail(problem.replace(str(self.copy), "").replace(str(self.own), ""))
        return None

    def file(self, path):
        """A path in the output as a path in the repo."""
        path = posixpath.normpath(path)
        prefix = f"{self.copy}/"
        return path[len(prefix):] if path.startswith(prefix) else path


def _semgrep(scan):
    # Without a file of this name, Semgrep leaves out folders such as tests by itself.
    (scan.copy / ".semgrepignore").write_text("# nothing\n")
    data = scan.json("scan", "--config", "p/default", "--json", "--metrics=off", "--disable-version-check", "--disable-nosem",
                     "--no-git-ignore", ".")
    if data is None:
        return
    if data["errors"]:
        scan.problems.append(f"it reports {len(data['errors'])} errors, so some files may not be scanned completely")
    for result in data["results"]:
        cwes = result["extra"].get("metadata", {}).get("cwe", [])
        yield _lead("semgrep", scan.file(result["path"]), result["start"]["line"], result["check_id"], result["extra"]["message"],
                    cwes=[cwes] if isinstance(cwes, str) else cwes)


def _gitleaks(scan):
    # It redacts by itself, and neither the match nor the secret is read here.
    report = scan.own / "report.json"
    data = scan.json("dir", ".", "--report-format", "json", "--report-path", str(report), "--redact", "--exit-code", "0",
                     "--ignore-gitleaks-allow", "--no-banner", "--log-level", "error", report=report)
    for result in data or []:
        yield _lead("gitleaks", scan.file(result["File"]), result["StartLine"], result["RuleID"], result["Description"], cwes=["CWE-798"])


def _trivy(scan):
    # Offline refers to the Maven repositories that a pom.xml names; the database is still downloaded.
    data = scan.json("fs", "--scanners", "vuln", "--format", "json", "--offline-scan", "--quiet", ".",
                     env={"TRIVY_DISABLE_TELEMETRY": "true", "TRIVY_SKIP_VERSION_CHECK": "true"})
    for target in (data or {}).get("Results") or []:
        for found in target.get("Vulnerabilities") or []:
            yield _lead("trivy", scan.file(target["Target"]), 0, "vulnerable-dependency", found.get("Title") or "",
                        package=found["PkgName"], version=found["InstalledVersion"], advisories=[found["VulnerabilityID"]],
                        fixed_in=found.get("FixedVersion") or "")


def _osv_scanner(scan):
    settings = scan.own / "osv-scanner.toml"
    settings.write_text("")
    data = scan.json("scan", "source", "--recursive", "--no-ignore", "--no-resolve", "--no-call-analysis=go", "--config", str(settings),
                     "--format", "json", ".")
    for source in (data or {}).get("results") or []:
        for entry in source["packages"]:
            package = entry["package"]
            for found in entry.get("vulnerabilities") or []:
                yield _lead("osv-scanner", scan.file(source["source"]["path"]), 0, "vulnerable-dependency", found.get("summary") or "",
                            package=package["name"], version=package["version"],
                            advisories=_ids(found))


def _pip_audit(scan):
    # Without pip it builds no package: building one would run its code.
    for path in _some(scan, sorted(scan.copy.rglob("requirements.txt"))):
        file = path.relative_to(scan.copy).as_posix()
        data = scan.json("--requirement", f"./{file}", "--no-deps", "--disable-pip", "--format", "json", "--progress-spinner", "off")
        # Older versions print the list alone.
        packages = data["dependencies"] if isinstance(data, dict) else data or []
        skipped = [package for package in packages if "skip_reason" in package]
        if skipped:
            scan.problems.append(f"it skipped {len(skipped)} packages of {file}")
        for package in packages:
            for found in package.get("vulns") or []:
                yield _lead("pip-audit", file, 0, "vulnerable-dependency", found.get("description") or "",
                            package=package["name"], version=package["version"],
                            advisories=_ids(found), fixed_in=", ".join(found.get("fix_versions") or []))


def _npm_audit(scan):
    locks = [path for path in sorted(scan.copy.rglob("*.json")) if re.fullmatch(NPM_LOCK, path.name)]
    for number, lock in enumerate(_some(scan, locks)):
        # In a folder of its own, npm cannot take a package.json above it for the project.
        folder = scan.own / str(number)
        folder.mkdir()
        for path in (lock, lock.with_name("package.json")):
            if path.is_file():
                (folder / path.name).write_bytes(path.read_bytes())
        data = scan.json("audit", "--json", "--package-lock-only", "--ignore-scripts", cwd=folder)
        if data is None:
            continue
        if "vulnerabilities" not in data:
            scan.fail("it gave no result: " + str(data.get("message") or data.get("error") or "")[:200])
            continue
        versions = json.loads(lock.read_text(encoding="utf-8")).get("packages", {})
        for name, found in data["vulnerabilities"].items():
            for reason in found["via"]:
                if isinstance(reason, str):  # it only depends on a vulnerable package, which has its own entry
                    continue
                for node in found["nodes"][:10]:
                    yield _lead("npm-audit", lock.relative_to(scan.copy).as_posix(), 0, "vulnerable-dependency",
                                f"{reason['title']} (affected: {reason['range']})", package=name,
                                version=str(versions.get(node, {}).get("version", "")), advisories=ADVISORY.findall(reason["url"]))


def _ids(found):
    return [found["id"], *(found.get("aliases") or [])]


def _some(scan, projects):
    if len(projects) > MAX_PROJECTS:
        scan.problems.append(f"only the first {MAX_PROJECTS} of {len(projects)} projects were scanned")
    return projects[:MAX_PROJECTS]


SCAN = {"semgrep": _semgrep, "gitleaks": _gitleaks, "trivy": _trivy, "osv-scanner": _osv_scanner, "pip-audit": _pip_audit,
        "npm-audit": _npm_audit}


# Leads


def _lead(scanner, file, line, rule, message, cwes=(), package="", version="", advisories=(), fixed_in=""):
    """A result with exactly the fields that are used, or an error."""
    for value in (file, rule, message, package, version, fixed_in, *cwes, *advisories):
        if not isinstance(value, str):
            raise TypeError("not a text")
    if type(line) is not int or line < 0:
        raise TypeError("not a line")
    return {
        "scanners": [scanner], "file": file, "line": line, "rule": rule[:200], "message": " ".join(message.split())[:MAX_TEXT],
        "cwes": sorted({int(number) for cwe in cwes for number in re.findall(r"CWE-(\d{1,5})", cwe)}),
        "package": package[:200], "version": version[:100],
        "advisories": sorted(advisory for advisory in set(advisories) if ADVISORY.fullmatch(advisory))[:20],
        "fixed_in": fixed_in[:200],
    }


def _joined(leads):
    """One lead for each vulnerable package of a file, whichever scanners and advisories name it."""
    joined = {}
    for lead in leads:
        name = re.sub(r"[-_.]+", "-", lead["package"].lower())
        key = (lead["file"], name, lead["version"]) if name else (lead["file"], lead["line"], lead["rule"], *lead["scanners"])
        first = joined.setdefault(key, lead)
        if first is not lead:
            for field in ("scanners", "advisories"):
                first[field] = sorted({*first[field], *lead[field]})
            for field in ("message", "fixed_in"):
                if lead[field] and lead[field] not in first[field]:
                    first[field] = f"{first[field]}; {lead[field]}".strip("; ")[:2 * MAX_TEXT]
    return list(joined.values())


def _as_items(leads, repo, cleaner):
    """Leads as items for the shares of the finders, with the lead itself next to the place."""
    items, seen, texts = [], Counter(), {}
    for lead in leads:
        file, line = lead["file"], lead["line"]
        if lead["package"]:
            if file not in texts:
                texts[file] = (repo / file).read_text(encoding="utf-8", errors="replace").split("\n")
            line = _line_of(lead["package"], texts[file])
        key = json.dumps([file, line, lead["rule"], lead["package"], lead["version"]])
        seen[key] += 1
        items.append({
            "id": f"{KIND}-{hashlib.sha256(f'{key}{seen[key]}'.encode()).hexdigest()[:10]}",
            "kind": KIND, "file": cleaner.tokens(file), "line": max(line, 1), "perspectives": [_perspective(lead)],
            "test_code": inventory.is_test_code(file),
            "lead": {field: cleaner.text(value) if isinstance(value, str) else value
                     for field, value in lead.items() if field not in ("file", "line", "cwes")},
        })
    return sorted(items, key=lambda item: (item["file"], item["line"], item["id"]))


def _perspective(lead):
    if lead["package"] or DELIVERY.search(lead["file"].lower()):
        return "supply-chain"
    return next((PERSPECTIVE_BY_CWE[cwe] for cwe in lead["cwes"] if cwe in PERSPECTIVE_BY_CWE), "injection")


def _line_of(package, lines):
    """Where a lock file or manifest names a package, or 1."""
    word = re.compile(rf"(?<![\w.@/-]){re.escape(package)}(?![\w./-])", re.IGNORECASE)
    in_tree = f'node_modules/{package}"'
    return next((number for number, line in enumerate(lines, 1) if in_tree in line),
                next((number for number, line in enumerate(lines, 1) if word.search(line)), 1))


def advisories_in(texts, leads):
    """The advisories that a finding names, each with the scanners that report it for this repo.

    An agent can remember a CVE wrongly. One that no scanner reported was not looked up by anybody.
    """
    known = {}
    for item in leads:
        for advisory in item["lead"]["advisories"]:
            known.setdefault(advisory.upper(), []).append(item["lead"])
    named = dict.fromkeys(match.upper() for text in texts for match in re.findall(ADVISORY.pattern, text, re.IGNORECASE))
    return [{
        "id": advisory if not advisory.startswith("GHSA") else "GHSA" + advisory[4:].lower(),
        "confirmed_by": sorted({scanner for lead in known.get(advisory, []) for scanner in lead["scanners"]}),
        "packages": sorted({f"{lead['package']} {lead['version']}".strip() for lead in known.get(advisory, [])}),
    } for advisory in list(named)[:50]]
