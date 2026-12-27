#!/usr/bin/env python3
"""Runs a small script against a disposable copy of the assessed repo, to measure whether a finding is real.

Usage:
  python3 -E probe.py run RUN_DIR FINDING --language python|node [--install PACKAGE]... [--seconds N]
                          [--repo REPO] < SCRIPT
      FINDING is the reference of a finding, such as C1. PACKAGE is name==version or
      name[extra]==version for Python and name@version for Node.js, in the version that the repo pins
  python3 -E probe.py repeat RUN_DIR PROBE [--repo REPO]
      run a recorded probe, such as C1-1, in a new copy, print the result and record nothing

The script finds the copy in the folder "repo" next to it. It decides by itself: its last line
is "PROBE confirms" or "PROBE disproves". Only that line counts, and only when the script ended
by itself within its limits. Probes run only when the user turned them on for this assessment.
The record of a probe is described in docs/formats.md.
"""
import argparse
import importlib.util
import json
import os
import re
import sys
import tempfile
import time
from pathlib import Path

import inventory
import pins
import preflight
import programs
from redact import cleaner_for

VERSION = 1
SECONDS, MAX_SECONDS = 30, 120
MEMORY_MB, FILE_MB = 1024, 100
INSTALL_SECONDS = 120
MAX_FOR_FINDING, MAX_PROBES = 3, 24
MAX_SCRIPT = 50_000
MAX_OUTPUT = 8_000  # characters that are recorded
COPY_BYTES = 20_000_000
ISOLATE = Path(__file__).resolve().parent / "isolate.py"
SCRIPTS = {"python": "probe.py", "node": "probe.mjs"}
# Files that often hold credentials. The copy goes without them.
CREDENTIALS = re.compile(
    r"(?:^|/)(?:\.env(?:\.(?!example|sample|template|dist)[^/]*)?|\.npmrc|\.yarnrc(?:\.yml)?|\.pypirc|\.netrc|\.git-credentials|\.dockercfg"
    r"|id_(?:rsa|dsa|ecdsa|ed25519)|[^/]*\.(?:pem|key|p12|pfx|jks|keystore|kdbx|tfstate)|(?:client_)?(?:secrets?|credentials?)[^/]*\.(?:json|ya?ml|toml)"
    r"|service[_-]?account[^/]*\.json|settings\.local\.json|\.(?:aws|ssh|kube|gnupg|docker)/.*)\Z", re.IGNORECASE)
VERDICT = re.compile(r"PROBE (confirms|disproves)")


class Blocked(ValueError):
    """The probe was not run at all."""


def isolation():
    """What this machine can cut off for a probe: { network, files, processes, problem }."""
    with tempfile.TemporaryDirectory(prefix="probe-") as folder:
        folder = Path(folder).resolve()
        _, got = start([sys.executable, "-I", "-c", ""], folder, {}, 20)
    return {**{name: bool(got.get(name)) for name in ("network", "files", "processes")}, "problem": got.get("problem")}


def start(command, work, env, seconds, network=False, needs=()):
    """Runs a command in `work`. Returns its outcome and what isolate.py got."""
    reading, writing = os.pipe()
    options = {"work": str(work), "command": command, "report": writing, "network": network, "needs": list(needs),
               "memory_mb": MEMORY_MB, "file_mb": FILE_MB}
    try:
        outcome = programs.run([sys.executable, "-I", str(ISOLATE), json.dumps(options)], work, env, seconds, pass_fds=(writing,))
    finally:
        os.close(writing)
    with os.fdopen(reading, "rb") as report:
        text = report.read()
    return outcome, json.loads(text) if text else {"problem": "the isolation could not be set up"}


def environment(work, program):
    """Nothing of the user's environment, so no tokens and no settings of other tools."""
    return {
        "PATH": os.pathsep.join([str(Path(program).parent), "/usr/local/bin", "/usr/bin", "/bin"]), "LANG": "C.UTF-8",
        "HOME": str(work / "home"), "TMPDIR": str(work / "tmp"), "PYTHONPATH": str(work / "python"), "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1", "PYTHONUNBUFFERED": "1", "NO_COLOR": "1",
    }


def execute(repo, setting, language, script, packages, seconds):
    """One run in a new copy. Returns the fields of the record that depend on it."""
    result = {"state": "blocked", "verdict": None, "problem": None, "exit_code": None, "seconds": None, "output": "", "limits": None,
              "files_left_out": 0}
    with tempfile.TemporaryDirectory(prefix="probe-") as folder:
        work = Path(folder).resolve()
        try:
            program = sys.executable if language == "python" else programs.find("node", repo)
            if not program:
                raise Blocked("node is not installed")
            for name in ("repo", "home", "tmp", "python"):
                (work / name).mkdir()
            files = [file for file in programs.files_of(repo) if not CREDENTIALS.search(file)]
            left_out = programs.copy(repo, files, work / "repo", COPY_BYTES)
            env = environment(work, program)
            needs = ["network"] if setting["network"] == "cut-off" else []
            install(repo, files, language, packages, work, env, needs)
            (work / SCRIPTS[language]).write_text(script, encoding="utf-8")
            began = time.monotonic()
            outcome, got = start([program, str(work / SCRIPTS[language])], work, env, seconds, needs=needs)
            took = round(time.monotonic() - began, 2)
            if any(not got.get(name) for name in needs):
                raise Blocked(f"the network could not be cut off: {got.get('problem')}")
        except Blocked as error:
            return {**result, "problem": str(error)}
        output = outcome.stdout.decode("utf-8", "replace") + ("\n[errors]\n" + outcome.stderr if outcome.stderr.strip() else "")
        output = cleaner_for(repo).text(output.replace(str(work), "."))
    verdict, problem = judge(outcome)
    return {
        **result, "state": "failed" if problem else "measured", "verdict": verdict, "problem": problem, "exit_code": outcome.code,
        "seconds": took, "files_left_out": len(left_out),
        "output": output if len(output) <= MAX_OUTPUT else output[:MAX_OUTPUT // 2] + "\n[...]\n" + output[-MAX_OUTPUT // 2:],
        "limits": {
            "seconds": seconds, "memory_mb": MEMORY_MB if got.get("memory") else None, "file_mb": FILE_MB if got.get("file_size") else None,
            "network": "cut off, except localhost" if got.get("network") else "not cut off",
            "files": "read-only outside the copy" if got.get("files") else "not protected",
            "processes": "out of reach" if got.get("processes") else "in reach",
        },
    }


def judge(outcome):
    """The verdict that the script printed, or what is wrong with the run. A limit that was hit measures nothing."""
    if outcome.problem:
        return None, outcome.problem
    if outcome.code != 0:
        return None, f"the script ended with code {outcome.code}"
    lines = [line.strip() for line in outcome.stdout.decode("utf-8", "replace").strip().split("\n")]
    found = [match[1] for match in map(VERDICT.fullmatch, lines) if match]
    if len(found) != 1 or not VERDICT.fullmatch(lines[-1]):
        return None, 'the last line of its output has to be "PROBE confirms" or "PROBE disproves", and no other line may be'
    return found[0], None


def install(repo, files, language, packages, work, env, needs):
    """Fetches packages from the public registry into the disposable folder. Their own scripts do not run."""
    if not packages:
        return
    known = pins.pinned(language, {
        file: Path(repo, file).read_text(encoding="utf-8", errors="replace") for file in files
        if any(kind == "dependency-manifest" and pattern.search(file.lower()) for kind, pattern in inventory.FILE_KINDS)})
    wanted = []
    for package in packages:
        parsed = pins.parse(language, package)
        if not parsed:
            raise Blocked(f"--install {package[:200]!r} is not a package with an exact version. Accepted is {pins.ACCEPTED[language]}. "
                          "Correct the argument and run the script again")
        name, extras, version = parsed
        versions = known.get(pins.normal(language, name), set())
        if version not in versions:
            raise Blocked(f"{name} {version} is not pinned in a dependency file of the repo, which "
                          + (f"pins {', '.join(sorted(versions)[:5])}. Use that version" if versions else "pins no version of it. Leave it out"))
        wanted.append(f"{name}{extras}=={version}" if language == "python" else f"{name}@{version}")
    if language == "python":
        # What the packages need comes along, in the version that the repo pins when it pins one.
        limits = work / "constraints.txt"
        limits.write_text("".join(f"{name}=={next(iter(versions))}\n" for name, versions in sorted(known.items())
                                  if len(versions) == 1 and pins.PLAIN_VERSION.fullmatch(next(iter(versions)))),
                          encoding="utf-8")
        options = ["install", "--only-binary", ":all:", "--quiet", "--constraint", str(limits), "--target", str(work / "python"), *wanted]
        # A version manager can put a stand-in first on the PATH that works only with the user's settings.
        uv = None if importlib.util.find_spec("pip") else next(
            (path for path in programs.find_all("uv", repo) if start([path, "--version"], work, env, 20)[0].code == 0), None)
        if importlib.util.find_spec("pip"):
            command = [sys.executable, "-I", "-m", "pip", *options, "--no-input", "--disable-pip-version-check"]
        elif uv:
            command = [uv, "pip", *options, "--no-config", "--python", sys.executable]
        else:
            raise Blocked("this Python has no pip, and no uv on the PATH works without the settings of the user")
    else:
        npm = programs.find("npm", repo)
        if not npm:
            raise Blocked("npm is not installed")
        command = [npm, "install", "--ignore-scripts", "--no-audit", "--no-fund", "--no-package-lock", "--prefix", str(work), *wanted]
    outcome, _ = start(command, work, env, INSTALL_SECONDS, network=True)
    if outcome.problem or outcome.code != 0:
        said = cleaner_for(repo).text(" ".join(outcome.stderr.replace(str(work), ".").split())[-300:])
        raise Blocked(f"the packages could not be installed: {outcome.problem or said}")


def run(run_dir, repo, finding, language, script, packages, seconds):
    setting = settings(run_dir)
    if not re.fullmatch(r"C\d{1,4}", finding):
        raise ValueError(f"{finding} is not a reference of a finding")
    if not script.strip() or len(script) > MAX_SCRIPT:
        raise ValueError(f"the script comes through the standard input and has 1 to {MAX_SCRIPT} characters")
    # What is kept is what runs, so a secret is taken out first.
    script = cleaner_for(repo).text(script)
    folder, number = run_dir / "probes", 1
    folder.mkdir(exist_ok=True)
    if len(list(folder.iterdir())) >= MAX_PROBES:
        raise ValueError(f"this assessment had its {MAX_PROBES} probes")
    while True:
        if number > MAX_FOR_FINDING:
            raise ValueError(f"{finding} had its {MAX_FOR_FINDING} probes")
        try:
            (folder / f"{finding}-{number}").mkdir()
            break
        except FileExistsError:
            number += 1
    folder = folder / f"{finding}-{number}"
    (folder / SCRIPTS[language]).write_text(script, encoding="utf-8")
    result = {
        "version": VERSION, "id": folder.name, "finding": finding, "language": language, "script": SCRIPTS[language],
        "packages": packages, "command": f"{'python3' if language == 'python' else 'node'} {SCRIPTS[language]}",
        **execute(repo, setting, language, script, packages, seconds),
    }
    (folder / "result.json").write_text(inventory.to_json(result) + "\n", encoding="utf-8")
    return result


def repeat(run_dir, repo, name):
    setting = settings(run_dir)
    if not re.fullmatch(r"C\d{1,4}-\d", name):
        raise ValueError(f"{name} is not a probe")
    folder = run_dir / "probes" / name
    earlier = json.loads((folder / "result.json").read_text(encoding="utf-8"))
    language = earlier["language"]
    script = (folder / SCRIPTS[language]).read_text(encoding="utf-8")
    return execute(repo, setting, language, script, earlier["packages"], (earlier["limits"] or {}).get("seconds", SECONDS))


def settings(run_dir):
    setting = json.loads((run_dir / "preflight.json").read_text(encoding="utf-8"))["probes"]
    if not setting["on"]:
        raise ValueError("probes are off for this assessment. Only the user can turn them on, before it starts")
    return setting


def records(run_dir):
    """The records of all probes of a run by their ID, and the folders without a usable one."""
    found, unusable, folder = {}, [], run_dir / "probes"
    for path in sorted(folder.iterdir()) if folder.is_dir() else []:
        try:
            record = json.loads((path / "result.json").read_text(encoding="utf-8"))
            if record["version"] != VERSION or record["id"] != path.name or record["state"] not in ("measured", "failed", "blocked") \
                    or (record["state"] == "measured") != (record["verdict"] in ("confirms", "disproves")) \
                    or not isinstance(record["finding"], str) or not path.name.startswith(record["finding"] + "-") \
                    or record["state"] == "measured" and not (record["command"] and record["output"] and record["limits"]):
                raise ValueError("not a record")
            found[path.name] = record
        except (OSError, ValueError, KeyError, TypeError):
            unusable.append(path.name)
    return found, unusable


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    running, repeating = commands.add_parser("run"), commands.add_parser("repeat")
    running.add_argument("run_dir")
    running.add_argument("finding")
    running.add_argument("--language", choices=SCRIPTS, required=True)
    running.add_argument("--install", action="append", default=[], metavar="PACKAGE")
    running.add_argument("--seconds", type=int, default=SECONDS, choices=range(1, MAX_SECONDS + 1), metavar=f"1-{MAX_SECONDS}")
    repeating.add_argument("run_dir")
    repeating.add_argument("probe")
    for command in (running, repeating):
        command.add_argument("--repo", help="the assessed repo, when the run folder is outside of it")
    options = parser.parse_args()
    try:
        run_dir = Path(options.run_dir).resolve()
        repo = preflight.repo_of(run_dir, options.repo)
        if options.command == "run":
            script = sys.stdin.buffer.read(4 * MAX_SCRIPT + 1).decode("utf-8")
            result = run(run_dir, repo, options.finding, options.language, script, options.install, options.seconds)
        else:
            result = repeat(run_dir, repo, options.probe)
    except KeyError as error:
        sys.exit(f"probe.py: a file lacks the field {error}")
    except (OSError, ValueError) as error:
        sys.exit(f"probe.py: {error}")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
