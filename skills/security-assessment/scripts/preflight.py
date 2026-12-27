"""What the user has to know before an assessment: where a report would go, and who could read it there.

A report names unfixed weaknesses, so it must not reach a public repo without a decision of
the user. Whether the repo is public follows from its git remotes. In doubt it is unknown, and
the user is asked. Nothing here writes into the repo.
"""
import hashlib
import json
import os
import re
from pathlib import Path

import known
import programs

SECONDS = 20
OUTSIDE = "security-assessments"  # in the home folder of the user
GITHUB = re.compile(r"(?:https?://(?:[^/@\s]{1,200}@)?(?:www\.)?github\.com/|(?:ssh://)?git@(?:ssh\.)?github\.com(?::\d{1,5})?[:/])"
                    r"([A-Za-z0-9][A-Za-z0-9-]{0,99}/[\w.-]{1,100}?)(?:\.git)?/?")


def visibility(repo):
    """{ status, reason }: `public`, `private`, `no-remote` or `unknown`."""
    def answer(status, reason):
        return {"status": status, "reason": reason}

    remotes, problem = _remotes(repo)
    if problem:
        return answer("unknown", problem)
    if not remotes:
        return answer("no-remote", "the folder has no git remote")
    names = [match and match[1] for match in map(GITHUB.fullmatch, remotes)]
    gh = programs.find("gh", repo)
    unclear = []
    if not gh and any(names):
        unclear.append("the GitHub CLI (gh) is not installed")
    for name in dict.fromkeys(filter(None, names)) if gh else ():
        seen = run_gh(repo, "repo", "view", f"github.com/{name}", "--json", "visibility", "--jq", ".visibility") or ""
        if seen == "PUBLIC":
            return answer("public", f"{name} on GitHub is public")
        if seen not in ("PRIVATE", "INTERNAL"):
            unclear.append(f"gh could not look up {name}")
    if None in names:
        unclear.append("a remote is not on github.com")
    return answer("unknown", "; ".join(unclear)) if unclear else answer("private", "every remote is a private repo on GitHub")


def run_gh(repo, *arguments):
    """What the GitHub CLI prints, or None when it is not installed or fails."""
    gh = programs.find("gh", repo)
    if not gh:
        return None
    # Its login comes from its own settings in the home folder. It runs outside the repo.
    login = {name: os.environ[name] for name in ("GH_TOKEN", "GITHUB_TOKEN", "GH_CONFIG_DIR") if name in os.environ}
    outcome = programs.run([gh, *arguments], "/", programs.environment(
        repo, GH_PROMPT_DISABLED="1", GH_NO_UPDATE_NOTIFIER="1", **login), SECONDS)
    return outcome.stdout.decode("utf-8", "replace").strip() if outcome.code == 0 and not outcome.problem else None


def _remotes(repo):
    """The addresses of all remotes, and why they are not known or None."""
    # A folder above can hold the repo, too.
    in_git = any(os.path.lexists(folder / ".git") for folder in (repo, *repo.parents))
    git = programs.find("git", repo)
    if not git:
        return [], "git is not installed, so the remotes are not known" if in_git else None

    def ask(*arguments):
        return programs.run([git, "-C", str(repo), *arguments], "/", programs.environment(repo), SECONDS)

    # Git ignores the settings of a repo that belongs to somebody else, and would then show no remote.
    if in_git and ask("rev-parse", "--git-dir").code != 0:
        return [], "git cannot open the repo, so its remotes are not known"
    outcome = ask("config", "--null", "--get-regexp", r"^remote\..*\.(url|pushurl)$")
    if outcome.problem or outcome.code not in (0, 1):  # 1: there is none
        return [], "git could not read the remotes"
    text = outcome.stdout.decode("utf-8", "replace")
    return [entry.partition("\n")[2].strip() for entry in text.split("\0") if entry], None


def outside_folder(repo, base=None):
    """The folder for this repo outside of it, the same for every run and every clone with the same remote."""
    base = Path(base).expanduser() if base else Path.home() / OUTSIDE
    if not base.is_absolute():
        base = Path.cwd() / base
    base = base.resolve()
    if base == repo or base.is_relative_to(repo):
        raise ValueError(f'{base} is inside the assessed repo. Use "--output repo" for its docs/security, or a folder outside')
    remotes, _ = _remotes(repo)
    # A repo that got a remote after its first assessment keeps its folder.
    keys = [*(re.sub(r"^\w+://(?:[^/@]*@)?|^git@|\.git/?$", "", remote).replace(":", "/").lower() for remote in remotes[:1]), str(repo)]
    name = re.sub(r"[^\w.-]", "-", repo.name)[:60] or "repo"
    folders = [base / f"{name}-{hashlib.sha256(key.encode()).hexdigest()[:8]}" for key in keys]
    return next((folder for folder in folders if folder.is_dir()), folders[0])


def earlier_runs(folder):
    return sum(bool(known.RUN_FOLDER.fullmatch(name)) for name in os.listdir(folder)) if folder.is_dir() else 0


def repo_of(run_dir, repo=None):
    """The assessed repo of a run folder. Only a run folder outside the repo needs to be told."""
    if json.loads((run_dir / "preflight.json").read_text(encoding="utf-8"))["in_repo"]:
        return run_dir.parent.parent.parent
    if repo is None or not Path(repo).is_dir():
        raise ValueError("the run folder is outside the assessed repo: add --repo with the folder of the repo")
    return Path(repo).resolve()
