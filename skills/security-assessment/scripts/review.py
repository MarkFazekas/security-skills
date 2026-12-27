#!/usr/bin/env python3
"""Says what a review is about: the target, its changed files, the security-relevant places in them, and the guidance that fits.

Usage: python3 -E review.py REPO [--pr NUMBER|URL | --branch NAME [--base NAME] | --uncommitted | --commit REF | --paths PATH ...]

Without a target it takes the most likely one and says why. It writes no file in the working tree. For a pull
request that is not here yet, Git fetches its commits, without a branch or tag that names them. Nothing of the repo is run.
The output is described in docs/formats.md.
"""
import argparse
import json
import os
import re
import shlex
import sys
import tempfile
from pathlib import Path

import guidance
import inventory
import preflight
import programs

VERSION = 1
REFERENCES = Path(__file__).resolve().parent.parent / "references"
SECONDS = 60
FETCH_SECONDS = 300
MAX_FILES = 1_000
# What Git should not do on its own here: hooks, helpers and maintenance that the settings of a repo can name.
QUIET = ("-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "gc.auto=0", "-c", "maintenance.auto=false")
CHANGES = {"A": "added", "D": "deleted", "M": "modified", "R": "renamed", "T": "type changed", "U": "has a merge conflict"}
HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", re.MULTILINE)
PULL_REQUEST = re.compile(r"(?:https://github\.com/([\w.-]+/[\w.-]+)/pull/|#?)(\d{1,9})(?:[/?#].*)?")
SUBMODULE = "160000"
WHOLE = [[1, None]]  # every line


class Repo:
    """The Git side: which commits there are and what differs between them."""

    def __init__(self, folder):
        self.folder, self.git = folder, programs.find("git", folder)
        found = self.ask("rev-parse", "--show-toplevel", "--is-inside-work-tree") if self.git else None
        if not self.git or found.code != 0:
            raise ValueError("this is not a Git repo that can be opened here, so nothing tells what changed. Name files with --paths")
        self.folder = Path(found.stdout.decode("utf-8", "surrogateescape").split("\n")[0]).resolve()

    def ask(self, *arguments, seconds=SECONDS):
        more = {name: os.environ[name] for name in ("SSH_AUTH_SOCK", "GH_TOKEN", "GITHUB_TOKEN", "GH_CONFIG_DIR") if name in os.environ}
        env = programs.environment(self.folder, GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0", GIT_LITERAL_PATHSPECS="1", **more)
        return programs.run([self.git, "-C", str(self.folder), *QUIET, *arguments], "/", env, seconds)

    def text(self, *arguments, seconds=SECONDS):
        """The output, or None when Git refused."""
        outcome = self.ask(*arguments, seconds=seconds)
        if outcome.problem:
            raise ValueError(f"git {arguments[0]} {outcome.problem}")
        return outcome.stdout.decode("utf-8", "surrogateescape").strip("\n") if outcome.code == 0 else None

    def commit(self, name):
        return None if name.startswith("-") else self.text("rev-parse", "--verify", "--quiet", f"{name}^{{commit}}")

    def needed(self, name):
        commit = self.commit(name)
        if not commit:
            raise ValueError(f"there is no branch or commit {name} here")
        return commit

    def merge_base(self, one, other):
        base = self.text("merge-base", one, other)
        if not base:
            raise ValueError("no common commit was found. When this is a shallow clone, run: git fetch --unshallow")
        return base

    def diff(self, *arguments):
        found = self.text("diff", "-M", "--no-ext-diff", "--no-textconv", *arguments)
        if found is None:  # it must not look like "nothing changed"
            raise ValueError("git could not compare the versions; some of the history may be missing here")
        return found

    def changes(self, base, head):
        """(status, path, earlier path, mode, blob) for each file between two commits, or from one to the files here."""
        fields = self.diff("--raw", "-z", "--no-abbrev", base, *filter(None, [head])).split("\0")
        found, position = {}, 0
        while position < len(fields) and fields[position].startswith(":"):
            _, mode, _, blob, status = fields[position].split(" ")
            names = fields[position + 1:position + (3 if status[0] in "RC" else 2)]
            position += 1 + len(names)
            found[names[-1]] = (status[0], names[-1], names[0] if len(names) == 2 else None, mode, blob)
        return list(found.values())

    def lines(self, base, head, names):
        """The changed lines in the new file, and the lines after which something was only removed."""
        patch = self.diff("-U0", "--no-color", base, *filter(None, [head]), "--", *names)
        hunks = [(int(start), 1 if count is None else int(count)) for start, count in
                 ((match[1], match[2]) for match in HUNK.finditer(patch))]
        return [[start, start + count - 1] for start, count in hunks if count], [start for start, count in hunks if not count]


def likely_target(repo):
    """For a request that names nothing: the work on this branch, or else what is not committed, or else the last commit."""
    if not repo.commit("HEAD"):
        return uncommitted(repo, "there is no commit yet")
    ahead = own_commits(repo)
    if ahead:
        name, base, count = ahead
        branch = repo.text("symbolic-ref", "--short", "--quiet", "HEAD") or "the checked out commit"
        return {"kind": "branch", "name": branch, "base": base, "head": None,
                "why": f"{branch} has {count} commit{'s' * (count != 1)} that {name} lacks; what is not committed yet is included"}
    target = uncommitted(repo, "nothing on this branch is new, and there are changes that are not committed")
    if repo.changes("HEAD", None) or untracked(repo):
        return target
    return one_commit(repo, "HEAD", "no work is in progress here, so this is the last commit")


def own_commits(repo):
    """The branch that this one probably started from, their common commit, and the number of commits since."""
    current = repo.text("symbolic-ref", "--short", "--quiet", "HEAD")
    names = [name for branch in main_branches(repo) for name in (f"origin/{branch}", branch) if name != current]
    found = []
    for name in names:
        if repo.commit(name):
            common = repo.merge_base(repo.commit(name), "HEAD")
            found.append((int(repo.text("rev-list", "--count", f"{common}..HEAD")), name, common))
    if not found:
        return None
    count, name, common = min(found, key=lambda entry: entry[0])
    return (name, common, count) if count else None


def main_branches(repo):
    head = repo.text("symbolic-ref", "--short", "--quiet", "refs/remotes/origin/HEAD")
    return [head.partition("/")[2]] if head else ["main", "master"]


def uncommitted(repo, why):
    # Before the first commit, everything differs from the empty tree.
    base = repo.commit("HEAD") or repo.text("hash-object", "-t", "tree", "/dev/null")
    return {"kind": "uncommitted", "name": "changes that are not committed", "base": base, "head": None, "why": why}


def one_commit(repo, name, why):
    head = repo.needed(name)
    before = repo.commit(f"{head}^")
    if not before and repo.text("rev-parse", "--is-shallow-repository") == "true":
        raise ValueError(f"this is a shallow clone without the commit before {head[:12]}, so nothing tells what changed. "
                         "Run: git fetch --deepen 1, or name files with --paths")
    return {"kind": "commit", "name": head[:12], "head": head, "why": why,
            "base": before or repo.text("hash-object", "-t", "tree", "/dev/null")}


def untracked(repo):
    return [name for name in (repo.text("ls-files", "--others", "--exclude-standard", "-z", "--full-name") or "").split("\0") if name]


def one_branch(repo, name, base):
    """The branch that is checked out counts with everything that is not committed yet."""
    head = repo.needed(name)
    here = name == repo.text("symbolic-ref", "--short", "--quiet", "HEAD")
    names = [base] if base else [other for branch in main_branches(repo) for other in (f"origin/{branch}", branch) if other != name]
    found = [(int(repo.text("rev-list", "--count", f"{common}..{head}")), other, common) for other in names if repo.commit(other) or base
             for common in [repo.merge_base(repo.needed(other), head)]]
    if not found:
        raise ValueError(f"nothing tells where {name} started. Name that branch with --base")
    _, other, common = min(found, key=lambda entry: entry[0])
    return {"kind": "branch", "name": name, "base": common, "head": None if here else head,
            "why": f"named in the request, compared with its merge base with {other}" + "; what is not committed yet is included" * here}


def pull_request(repo, given, notes):
    """Its commits, fetched when they are not here. gh knows the branch it goes to; without gh, that is the main branch of the repo."""
    match = PULL_REQUEST.fullmatch(given)
    if not match:
        raise ValueError(f"{given} is neither the number of a pull request nor its address on GitHub")
    wanted, number = match[1], match[2]
    remotes = {}
    for entry in (repo.text("config", "--null", "--get-regexp", r"^remote\..*\.url$") or "").split("\0"):
        key, _, address = entry.partition("\n")
        github = preflight.GITHUB.fullmatch(address.strip())
        if github:
            remotes.setdefault(key[len("remote."):-len(".url")], (github[1], address.strip()))
    fitting = [remote for name in ("upstream", "origin", *remotes) if (remote := remotes.get(name))
               and (not wanted or remote[0].lower() == wanted.lower())]
    if not fitting:
        raise ValueError("no remote of this repo is " + (f"{wanted} on GitHub, so its code is not here" if wanted else "on GitHub"))
    name, address = fitting[0]
    told = preflight.run_gh(repo.folder, "pr", "view", number, "--repo", f"github.com/{name}", "--json", "baseRefName,baseRefOid,headRefOid")
    if told:
        branch, base, head = (json.loads(told)[field] for field in ("baseRefName", "baseRefOid", "headRefOid"))
    else:
        seen = repo.text("ls-remote", "--symref", address, "HEAD", f"refs/pull/{number}/head", seconds=FETCH_SECONDS) or ""
        refs = {ref: value for value, _, ref in (line.partition("\t") for line in seen.split("\n"))}
        default = re.search(r"^ref: refs/heads/(\S+)\tHEAD$", seen, re.MULTILINE)
        if f"refs/pull/{number}/head" not in refs or not default:
            raise ValueError(f"pull request {number} of {name} cannot be read. Is the number right, and may this machine read the repo?")
        branch, base, head = default[1], refs["HEAD"], refs[f"refs/pull/{number}/head"]
        notes.append(f"gh could not tell where the pull request goes, so it is compared with {branch}")
    if not (repo.commit(head) and repo.commit(base)):
        outcome = repo.ask("fetch", "--quiet", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", address,
                           f"refs/pull/{number}/head", f"refs/heads/{branch}", seconds=FETCH_SECONDS)
        if outcome.code != 0 or not (repo.commit(head) and repo.commit(base)):
            raise ValueError(f"the commits of pull request {number} could not be fetched from {name}")
        notes.append("Git fetched the commits of the pull request; no branch, tag or file was changed")
    return {"kind": "pull-request", "name": f"{name}#{number}", "base": repo.merge_base(base, head), "head": head,
            "why": f"named in the request, compared with its merge base with {branch}"}


def named_paths(folder, names):
    """Files, and the files in folders. This works without Git, too."""
    everything = programs.files_of(folder)
    files = []
    for name in names:
        path = (folder / name).resolve()
        if path != folder and not path.is_relative_to(folder):
            raise ValueError(f"{name} is not in the repo")
        inner = "" if path == folder else path.relative_to(folder).as_posix()
        own = [file for file in everything if not inner or file == inner or file.startswith(inner + "/")]
        if not own:
            raise ValueError(f"{name} holds no file that can be reviewed: it does not exist, or it is third-party code, build output or a link")
        files += own
    return {"kind": "paths", "name": ", ".join(names), "base": None, "head": None, "why": "named in the request"}, list(dict.fromkeys(files))


def scope(folder, choice):
    folder = Path(folder).resolve()
    if not folder.is_dir():
        raise ValueError(f"not a folder: {folder}")
    notes, repo = [], None
    if choice.paths:
        target, files = named_paths(folder, choice.paths)
        entries = [{"path": file, "change": "not compared", "lines": WHOLE, "removed_after": []} for file in files]
        return result(folder, target, entries, notes, inventory.take_inventory(folder, only=set(files)),
                      programs.files_of(folder), guidance.reader(folder), {}, "folder")
    repo = Repo(folder)
    if choice.pr:
        target = pull_request(repo, choice.pr, notes)
    elif choice.branch:
        target = one_branch(repo, choice.branch, choice.base)
    elif choice.commit:
        target = one_commit(repo, choice.commit, "named in the request")
    elif choice.uncommitted:
        target = uncommitted(repo, "named in the request")
    else:
        target = likely_target(repo)
    base, head = target["base"], target["head"]
    changes = repo.changes(base, head)
    new = [] if head else untracked(repo)
    entries = []
    for number, (status, path, earlier, mode, _) in enumerate(changes):
        if status == "D" or mode == SUBMODULE:
            lines, removed = [], []
        elif number < MAX_FILES:
            lines, removed = repo.lines(base, head, [name for name in (earlier, path) if name])
        else:
            lines, removed = WHOLE, []
        entries.append({"path": path, "change": CHANGES.get(status, "modified"), **({"earlier_path": earlier} if earlier else {}),
                        "lines": lines, "removed_after": removed})
    entries += [{"path": path, "change": "not in Git yet", "lines": WHOLE, "removed_after": []} for path in new]
    if len(changes) > MAX_FILES:
        notes.append(f"more than {MAX_FILES} files changed; the later ones count as changed in every line")
    if not entries:
        notes.append("nothing differs, so there is nothing to review")
    unread = [{"path": path, "reason": "submodule, whose code is in another repo"} for _, path, _, mode, _ in changes if mode == SUBMODULE]
    there = {path for status, path, _, mode, _ in changes if status != "D" and mode != SUBMODULE}
    at = f"git -C {shlex.quote(str(repo.folder))}"
    commands = {"diff": " ".join(filter(None, [at, "diff --no-ext-diff --no-textconv", base, head]))}
    if not head or repo.commit("HEAD") == head and not repo.changes("HEAD", None):
        listed = inventory.take_inventory(repo.folder, only=there | set(new))
        tracked = (repo.text("ls-files", "-z", "--full-name") or "").split("\0")
        return result(repo.folder, target, entries, notes, listed, tracked + new, guidance.reader(repo.folder), commands, "folder", unread)
    commands.update(read=f"{at} show {head}:'<path>'", search=f"{at} grep -n -F -e '<text>' {head}")
    with tempfile.TemporaryDirectory(prefix="review-") as copy:
        copy = Path(copy).resolve()
        for _, path, _, mode, blob in changes:
            if path in there and (problem := write_blob(repo, blob, mode, copy, path)):
                unread.append({"path": path, "reason": problem})
        listed = inventory.take_inventory(copy)
        tracked = (repo.text("ls-tree", "-r", "-z", "--name-only", "--full-tree", head) or "").split("\0")
        return result(repo.folder, target, entries, notes, listed, tracked, lambda path: repo.text("show", f"{head}:{path}") or "",
                      commands, f"commit {head}", unread)


def write_blob(repo, blob, mode, folder, path):
    """Puts a file of a commit into the temporary folder, for the inventory. Says why not, or returns None."""
    place = folder / path
    if mode == "120000":
        return "symbolic link"
    if os.path.isabs(path) or ".." in path.split("/"):
        return "a path that leads out of the repo"
    outcome = repo.ask("cat-file", "blob", blob)
    if outcome.code != 0 or outcome.problem:
        return "Git could not read it"
    try:
        place.parent.mkdir(parents=True, exist_ok=True)
        place.write_bytes(outcome.stdout)
    except OSError as error:
        return f"it could not be copied ({type(error).__name__})"
    return None


def result(folder, target, entries, notes, listed, all_files, read, commands, read_from, unread=()):
    there = [entry["path"] for entry in entries if entry["change"] != "deleted"]
    kinds = {item["kind"] for item in listed["items"]}
    return {
        "format": "security-assessment/review-scope",
        "version": VERSION,
        "repo": str(folder),
        "target": target,
        "read_from": read_from,
        "commands": commands,
        "references": [str(REFERENCES / name) for name in
                       guidance.for_review(there, kinds, inventory.PERSPECTIVES_BY_KIND, all_files, read)],
        "files": [with_items(entry, listed["items"]) for entry in entries],
        "not_read": [*listed["not_read"], *unread],
        "notes": notes,
    }


def with_items(entry, items):
    """The places of a file, first those on changed lines. A place that stands for the whole file changes with any line."""
    own = [item for item in items if item["file"] == entry["path"]]
    any_line = bool(entry["lines"] or entry["removed_after"])
    changed = [item for item in own if item["kind"] in inventory.WHOLE_FILE and any_line
               or any(start <= item["line"] <= (end or item["line"]) for start, end in entry["lines"])]
    spans = [str(start) if start == end else f"{start}-{end or ''}" for start, end in entry["lines"]]
    return {**entry, "lines": spans, "test_code": inventory.is_test_code(entry["path"]),
            "changed_items": [f"{item['line']} {item['kind']}" for item in changed],
            "other_items": [f"{item['line']} {item['kind']}" for item in own if item not in changed]}


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("repo", type=Path)
    chosen = parser.add_mutually_exclusive_group()
    chosen.add_argument("--pr", metavar="NUMBER|URL")
    chosen.add_argument("--branch", metavar="NAME")
    chosen.add_argument("--uncommitted", action="store_true")
    chosen.add_argument("--commit", metavar="REF")
    chosen.add_argument("--paths", metavar="PATH", nargs="+")
    parser.add_argument("--base", metavar="NAME", help="the branch that --branch started from")
    given = parser.parse_args()
    if given.base and not given.branch:
        parser.error("--base needs --branch")
    try:
        print(inventory.to_json(scope(given.repo, given)))
    except (ValueError, OSError) as error:
        sys.exit(f"error: {error}")


if __name__ == "__main__":
    main()
