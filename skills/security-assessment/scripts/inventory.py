#!/usr/bin/env python3
"""Lists the security-relevant items of a repo as JSON.

Usage: python3 -E inventory.py REPO

Assessed code is only read as text and parsed; it is never run or imported. Nothing in
the repo configures the inventory: ignore files and comments have no effect on it. Only
assessment.py passes on the exclusions of the organization profile, which the report shows.
The format is described in docs/formats.md.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time
from bisect import bisect_left
from collections import Counter
from pathlib import Path

from items_python import decode, python_items
from items_text import general_items, javascript_items, markup_items, shell_script_items

VERSION = 2

# The perspectives that have to check each kind of item. An endpoint is where input enters,
# so several of them start there.
PERSPECTIVES_BY_KIND = {
    "endpoint": ["authorization", "injection", "resource-exhaustion", "business-logic"],
    **dict.fromkeys(("database", "dynamic-code", "file", "html-sink", "http-client", "parser", "shell"), ["injection"]),
    "regex": ["resource-exhaustion"],
    **dict.fromkeys(("agent-tool", "mcp-client", "mcp-server", "model-call", "prompt-file", "retrieval"), ["ai"]),
    # Personal data that leaves the application or its lifetime, and work that nobody watches.
    **dict.fromkeys(("analytics", "data-job", "sensitive-log"), ["secrets"]),
    "background-job": ["business-logic"],
    **dict.fromkeys(("ci-workflow", "dependency-manifest", "docker", "hook", "instruction-file", "mcp-config", "skill"),
                    ["supply-chain"]),
}

# Test and sample code, by its path in lower case. It is listed and searched like other code, but last.
TEST_CODE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|specs?|e2e|cypress|fixtures|testdata|__fixtures__|mocks|__mocks__"
    r"|examples?|samples|demos|benchmarks)/"
    r"|(?:^|/)(?:test_[^/]*|conftest)\.py\Z|[^/]_(?:test|spec)\.[a-z]+\Z|\.(?:test|spec|stories|cy)\.[cm]?[jt]sx?\Z"
)
# The assessments of this plugin. What they found must not reach a finder (ADR 0004).
ASSESSMENTS = "docs/security"
TEST_CLASS = re.compile(r"[a-z\d](?:Tests?|Spec|IT)\.(?:java|kt|kts|scala|groovy|cs|fs|vb|php|swift)\Z")

# Reported as not read, except for Git's own data.
SKIPPED_FOLDERS = {
    **dict.fromkeys(
        ("node_modules", "bower_components", "jspm_packages", "site-packages", "venv", ".venv", "virtualenv",
         "vendor", "_vendor", "third_party", "third-party", ".yarn", ".pnpm-store", ".tox", ".nox", ".eggs"),
        "third-party code"),
    **dict.fromkeys(
        ("__pycache__", "build", "dist", "out", "target", "coverage", "htmlcov", ".next", ".nuxt", ".output",
         ".svelte-kit", ".turbo", ".parcel-cache", ".angular", ".gradle", ".terraform", ".cache",
         ".mypy_cache", ".pytest_cache", ".ruff_cache"),
        "build output or cache"),
}

# Files that are an item as a whole, by their path in lower case.
FILE_KINDS = [(kind, re.compile(rf"(?:^|/)(?:{pattern})\Z")) for kind, pattern in [
    ("ci-workflow", r"\.github/workflows/[^/]+\.ya?ml|action\.ya?ml|\.gitlab-ci\.yml|jenkinsfile"
                    r"|azure-pipelines\.ya?ml|\.circleci/config\.yml|bitbucket-pipelines\.yml"),
    ("docker", r"(?:docker|container)file(?:\.(?!dockerignore)[^/]+)?|[^/]+\.(?:docker|container)file"
               r"|(?:docker-)?compose(?:\.[^/]+)?\.ya?ml"),
    ("dependency-manifest",
     r"package\.json|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|pnpm-workspace\.yaml"
     r"|bun\.lockb?|deno\.jsonc?|deno\.lock|\.npmrc|\.yarnrc\.yml"
     r"|pyproject\.toml|setup\.py|setup\.cfg|pipfile|pipfile\.lock|poetry\.lock|uv\.lock|pdm\.lock|pylock\.toml"
     r"|[^/]*requirements[^/]*\.(?:txt|in)|requirements/[^/]+\.(?:txt|in)|environment\.ya?ml|\.pre-commit-config\.yaml"
     r"|\.gitmodules|go\.mod|go\.sum|cargo\.toml|cargo\.lock|gemfile|gemfile\.lock|[^/]+\.gemspec"
     r"|composer\.json|composer\.lock|pom\.xml|[^/]+\.gradle(?:\.kts)?|[^/]+\.(?:cs|fs|vb)proj"
     r"|packages\.config|packages\.lock\.json|directory\.packages\.props|mix\.exs|mix\.lock|package\.swift"),
    ("skill", r"skill\.md|\.claude/commands/.+\.md|\.claude-plugin/[^/]+\.json"),
    ("hook", r"\.claude/settings(?:\.[^/]+)?\.json|hooks\.json|\.(?:claude|cursor|codex|gemini)/hooks/.+|\.github/hooks/[^/]+\.json|\.husky/[^/_][^/]*"
             r"|monitors/monitors\.json|\.vscode/tasks\.json"),
    ("mcp-config", r"\.?mcp\.json|claude_desktop_config\.json|\.gemini/settings\.json|\.codex/config\.toml|\.lsp\.json"),
    # What an application tells its model, as far as it lies in files of its own.
    ("prompt-file",
     r"(?<!\.github/)prompts?/.+\.(?:md|mdx|txt|j2|jinja2?|ya?ml|json|toml|xml|hbs|mustache|liquid)|[^/]+\.(?:prompt|prompty)"
     r"|(?<!\.github/prompts/)[^/]+\.prompt\.(?:md|txt|ya?ml)|[^/]*(?:system|developer|agent)[_-]?(?:prompt|instructions?|message)s?[^/]*"
     r"\.(?:md|txt|j2|jinja2?|ya?ml|json|xml)|config/(?:agents|tasks)\.ya?ml"),
    ("instruction-file",
     r"(?:claude|agents|gemini)(?:\.local)?\.md|\.cursorrules|\.windsurfrules|\.clinerules|\.cursor/rules/.+"
     r"|\.windsurf/rules/.+|\.clinerules/.+|\.claude/rules/.+\.md|\.claude/output-styles/.+\.md|agents/[^/]+\.md"
     r"|\.github/copilot-instructions\.md|\.github/(?:instructions|prompts|agents)/.+\.md|llms(?:-full)?\.txt"),
]]
WHOLE_FILE = {kind for kind, _ in FILE_KINDS}

READERS = {
    "python": python_items,
    "javascript": javascript_items,
    "markup": markup_items,
    "general": general_items,
    "shell-script": shell_script_items,
}
LANGUAGE_BY_ENDING = {
    ending: language
    for language, endings in {
        "python": ".py .pyw",
        "javascript": ".js .mjs .cjs .jsx .ts .mts .cts .tsx",
        "markup": ".html .htm .xhtml .vue .svelte .astro .ejs .hbs .handlebars .mustache .njk .jinja .jinja2 .j2 "
                  ".liquid .erb .cshtml .razor .jsp .twig .pug",
        "general": ".java .kt .kts .scala .groovy .go .rb .php .phtml .cs .fs .vb .rs .c .h .cc .cpp .cxx .hpp .m .mm "
                   ".swift .dart .ex .exs .erl .clj .lua .pl .pm .r .jl .nim .zig .cr .hs .ml .sol .ipynb .pyx",
        "shell-script": ".sh .bash .zsh .ksh .fish .ps1 .psm1 .bat .cmd",
    }.items()
    for ending in endings.split()
}
LANGUAGE_BY_INTERPRETER = [
    (re.compile(rb"#!.{0,80}\bpython"), "python"),
    (re.compile(rb"#!.{0,80}\b(?:node|deno|bun|tsx?)\b"), "javascript"),
    (re.compile(rb"#!.{0,80}\b(?:ruby|perl|php|lua)"), "general"),
    (re.compile(rb"#!.{0,80}sh\b"), "shell-script"),
]

MAX_BYTES = 1_000_000
MINIFIED = re.compile(r"\.(?:min|bundle|chunk)\.[cm]?js\Z")
MINIFIED_BYTES, MINIFIED_LINE = 5_000, 500  # a longer file with longer lines on average is minified
MAX_ITEMS = 2_000  # in one file
FILE_SECONDS = 10
TOTAL_SECONDS = 300


def take_inventory(repo, excluded=(), only=None):
    """Lists the items of a repo, or of the files in `only`, paths from the root of the repo."""
    repo = Path(repo).resolve()
    items, not_read, other_files = [], [], Counter()
    left_out = {path: {"path": path, "files": 0, "code_files": 0} for path in excluded}
    code_files = 0
    deadline = time.monotonic() + TOTAL_SECONDS

    def skip(path, reason):
        name = path.relative_to(repo).as_posix()
        if only is None or name in only or any(file.startswith(name + "/") for file in only):
            not_read.append({"path": name, "reason": reason})

    def exclusion_of(path):
        file = path.relative_to(repo).as_posix()
        return next((entry for name, entry in left_out.items() if file == name or file.startswith(name + "/")), None)

    def folder_error(error):
        skip(Path(error.filename), "folder cannot be opened")

    with Reader() as reader:
        for folder, subfolders, names in os.walk(repo, onerror=folder_error):
            folder = Path(folder)
            for name in sorted(subfolders):
                reason = ("assessments, which finders do not read"
                          if (folder / name).relative_to(repo).as_posix() == ASSESSMENTS else skip_reason(folder / name))
                if name == ".git" or reason:
                    subfolders.remove(name)
                if reason and not exclusion_of(folder / name):
                    skip(folder / name, reason)
            for name in names:
                path = folder / name
                file = path.relative_to(repo).as_posix()
                if only is not None and file not in only:
                    continue
                kinds = [kind for kind, pattern in FILE_KINDS if pattern.search(file.lower())]
                language = LANGUAGE_BY_ENDING.get(path.suffix.lower())
                exclusion = exclusion_of(path)
                if exclusion:
                    exclusion["files"] += 1
                    exclusion["code_files"] += bool(kinds or language)
                    continue
                if path.is_symlink() or not path.is_file():
                    if kinds or language:
                        skip(path, "symbolic link" if path.is_symlink() else "not a regular file")
                    continue
                found = [(kind, 1, "") for kind in kinds]
                if not language and not path.suffix:
                    language = _language_of_script(path)
                code_files += bool(kinds or language)
                if language and time.monotonic() > deadline:
                    skip(path, f"the inventory stopped reading after {TOTAL_SECONDS} seconds")
                elif language:
                    listed, problem = reader.read(path, file, language)
                    if len(listed) > MAX_ITEMS:
                        problem = f"only the first {MAX_ITEMS} items are listed"
                        listed = sorted(listed, key=lambda item: item[1])[:MAX_ITEMS]
                    found += listed
                    if problem:
                        skip(path, problem)
                elif not kinds:
                    other_files[path.suffix.lower() or "(none)"] += 1
                items.extend(_with_ids(file, found))
    not_read += [{"path": path, "reason": "excluded by the profile of the assessed repo"}
                 for path in left_out if os.path.lexists(repo / path)]
    return {
        "format": "security-assessment/inventory",
        "version": VERSION,
        "items": sorted(items, key=lambda i: (i["file"], i["line"], i["id"])),
        "not_read": sorted(not_read, key=lambda n: n["path"]),
        "other_files": dict(sorted(other_files.items())),
        "code_files": code_files,
        "excluded": list(left_out.values()),
    }


def skip_reason(folder):
    if folder.is_symlink():
        return "symbolic link"
    if folder.name in SKIPPED_FOLDERS:
        return SKIPPED_FOLDERS[folder.name]
    if folder.name.endswith(".egg-info"):
        return "build output or cache"
    if os.path.lexists(folder / "pyvenv.cfg"):
        return "third-party code"
    return None


def _language_of_script(path):
    try:
        with path.open("rb") as file:
            start = file.read(200)
    except OSError:
        return None
    return next((language for pattern, language in LANGUAGE_BY_INTERPRETER if pattern.match(start)), None)


class Reader:
    """Reads files in a process of its own, so that no file can stop the inventory.

    Python's parser can crash on extreme code, and nothing in this process could end it
    when it takes too long.
    """

    def __init__(self):
        self.process = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self._stop()

    def read(self, path, file, language):
        """Returns the items as (kind, line, text), and what went wrong or None."""
        if not self.process:
            # Started by path: "-c" or "-m" would import modules from the current folder.
            compiled = ["-X", f"pycache_prefix={sys.pycache_prefix}"] if sys.pycache_prefix else []
            self.process = subprocess.Popen(
                [sys.executable, "-E", "-B", *compiled, __file__, "--read-files"],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                text=True, encoding="ascii",
            )
        timer = threading.Timer(FILE_SECONDS, self.process.kill)
        timer.start()
        try:
            self.process.stdin.write(json.dumps([str(path), file, language]) + "\n")
            self.process.stdin.flush()
            answer = self.process.stdout.readline()
        except OSError:
            answer = ""
        finally:
            timer.cancel()
        if not answer.endswith("\n"):
            self._stop()
            return [], f"reading it crashed or took more than {FILE_SECONDS} seconds"
        return json.loads(answer)

    def _stop(self):
        if self.process:
            self.process.kill()
            self.process.communicate()
            self.process = None


def read_files():
    """The other end of Reader: a request per line in, an answer per line out."""
    for request in sys.stdin:
        path, file, language = json.loads(request)
        try:
            answer = read_file(Path(path), file, language)
        except (OSError, ValueError, LookupError, RecursionError, MemoryError) as error:
            answer = [], f"cannot be read ({type(error).__name__})"
        print(json.dumps(answer), flush=True)


def read_file(path, file, language):
    with path.open("rb") as opened:
        source = opened.read(MAX_BYTES + 1)
    if len(source) > MAX_BYTES:
        return [], f"larger than {MAX_BYTES // 1_000_000} MB"
    problem = None
    if language == "python":
        try:
            return list(python_items(decode(source), file)), None
        except (SyntaxError, ValueError, LookupError, RecursionError, MemoryError) as error:
            language = "general"
            problem = (f"cannot be parsed as Python {sys.version_info[0]}.{sys.version_info[1]} "
                       f"({type(error).__name__}); searched with general patterns only")
    if language == "javascript" and (MINIFIED.search(file) or (
        len(source) > MINIFIED_BYTES and len(source) / (source.count(b"\n") + 1) > MINIFIED_LINE
    )):
        return [], problem or "minified or generated code"
    text = _as_text(source)
    line_ends = [match.start() for match in re.finditer("\n", text)]
    found = {}
    for kind, start, segment in READERS[language](text, file):
        found[kind, start] = segment
    return [(kind, bisect_left(line_ends, start) + 1, segment) for (kind, start), segment in found.items()], problem


def _as_text(source):
    """Any bytes give some text: what is not UTF-8 or UTF-16 is read byte by byte."""
    if source.startswith((b"\xff\xfe", b"\xfe\xff")):
        return source.decode("utf-16", errors="replace")
    try:
        return source.decode("utf-8-sig")
    except UnicodeDecodeError:
        return source.decode("latin-1")


def _with_ids(file, found):
    """Identical items in one file are told apart by their order."""
    seen = Counter()
    for kind, line, text in sorted(map(tuple, found)):
        seen[kind, text] += 1
        key = json.dumps([kind, file, text, seen[kind, text]])
        yield {
            "id": f"{kind}-{hashlib.sha256(key.encode()).hexdigest()[:10]}",
            "kind": kind,
            "file": file,
            "line": line,
            "perspectives": PERSPECTIVES_BY_KIND[kind],
            "test_code": is_test_code(file),
        }


def is_test_code(file):
    return bool(TEST_CODE.search(file.lower()) or TEST_CLASS.search(file))


def to_json(value, indent=""):
    """JSON with one line for each entry of a list, so that long lists stay readable in parts."""
    if not isinstance(value, (dict, list)) or not value:
        return json.dumps(value)
    inner = value.values() if isinstance(value, dict) else value
    if indent and not any(isinstance(v, dict) or isinstance(v, list) and any(isinstance(w, (dict, list)) for w in v)
                          for v in inner):
        return json.dumps(value)
    deeper = indent + "  "
    if isinstance(value, dict):
        lines = [f"{deeper}{json.dumps(k)}: {to_json(v, deeper)}" for k, v in value.items()]
        return "{\n" + ",\n".join(lines) + f"\n{indent}}}"
    return "[\n" + ",\n".join(deeper + to_json(v, deeper) for v in value) + f"\n{indent}]"


def main():
    if sys.argv[1:] == ["--read-files"]:
        return read_files()
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("repo", type=Path)
    repo = parser.parse_args().repo
    if not repo.is_dir():
        parser.error(f"not a folder: {repo}")
    print(to_json(take_inventory(repo)))


if __name__ == "__main__":
    main()
