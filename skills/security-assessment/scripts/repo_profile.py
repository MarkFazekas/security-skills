"""Reads the organization profile, .security/profile.json in the assessed repo.

Whoever controls the repo controls this file and the decision documents it names. So it is
checked strictly, it can only leave out and accept what the report then shows, and nothing
is read through a symbolic link or outside the repo. It is JSON, because Python 3.9 has no
reader for YAML or TOML. The format is described in docs/formats.md.
"""
import json
import os
import posixpath
import re
import unicodedata

FILE = ".security/profile.json"
VERSION = 1
DEFAULTS = {
    "fix_deadline_days": {"critical": 7, "high": 30, "medium": 90, "low": 180, "info": None},
    "data_types": [],
    "asvs_level": 2,
}
FIELDS = ("version", *DEFAULTS, "excluded_paths", "decisions")
MAX_BYTES = 64_000
MAX_ENTRIES = 50        # of each list
MAX_LENGTH = 200        # characters of an entry
MAX_DAYS = 3650
MAX_DOCUMENT_BYTES = 200_000
MIN_QUOTE, MAX_QUOTE = 20, 600  # characters; a shorter quote could stand in any document


def load(repo, ignore=False):
    """The settings that apply, and what the repo changed about them."""
    settings = {**DEFAULTS, "fix_deadline_days": dict(DEFAULTS["fix_deadline_days"])}
    profile = {"source": "defaults", "file": FILE, "settings": settings, "changes": [], "excluded": [], "decisions": []}
    if not os.path.lexists(repo / FILE):
        return profile
    if ignore:
        return {**profile, "source": "ignored"}
    try:
        given = _checked(_parsed(repo))
    except ValueError as error:
        raise ValueError(f"{FILE} in the assessed repo is not a valid profile: {error}. Correct it, or add "
                         "--ignore-profile to assess with the neutral defaults, without its exclusions and "
                         "decisions") from None

    def change(field, value, default):
        profile["changes"].append({"field": field, "value": value, "default": default})

    for level, days in given.get("fix_deadline_days", {}).items():
        change(f"fix_deadline_days.{level}", days, settings["fix_deadline_days"][level])
        settings["fix_deadline_days"][level] = days
    for field in ("data_types", "asvs_level"):
        if field in given:
            change(field, given[field], settings[field])
            settings[field] = given[field]
    profile["source"] = "repo"
    profile["excluded"] = [{"path": path} for path in given.get("excluded_paths", [])]
    profile["decisions"] = [{"file": file, "problem": read_document(repo, file)[1]} for file in given.get("decisions", [])]
    return profile


def _parsed(repo):
    path = repo / FILE
    if path.is_symlink() or path.parent.is_symlink():
        raise ValueError("it is reached through a symbolic link")
    if not path.is_file():
        raise ValueError("it is not a regular file")
    text, problem = _read_text(path, MAX_BYTES)
    if problem:
        raise ValueError(f"it is {problem}")

    def once(pairs):
        fields = {}
        for name, value in pairs:
            if name in fields:
                raise ValueError(f"{_shown(name)} is given twice")
            fields[name] = value
        return fields

    try:
        return json.loads(text, object_pairs_hook=once)
    except json.JSONDecodeError as error:
        raise ValueError(f"no JSON at line {error.lineno}, column {error.colno}: {error.msg}") from None
    except RecursionError:
        raise ValueError("it is nested too deeply") from None


def _checked(given):
    if not isinstance(given, dict):
        raise ValueError("it has to hold one JSON object")
    for field in given:
        if field not in FIELDS:
            raise ValueError(f"unknown field {_shown(field)}; the fields are {', '.join(FIELDS)}")
    if type(given.get("version")) is not int or given["version"] != VERSION:
        raise ValueError(f'it needs "version": {VERSION}')
    if "asvs_level" in given and (type(given["asvs_level"]) is not int or not 1 <= given["asvs_level"] <= 3):
        raise ValueError("asvs_level has to be 1, 2 or 3")
    deadlines = given.get("fix_deadline_days", {})
    if not isinstance(deadlines, dict):
        raise ValueError("fix_deadline_days has to be an object with a number of days for each severity")
    for level, days in deadlines.items():
        if level not in DEFAULTS["fix_deadline_days"]:
            raise ValueError(f"unknown severity {_shown(level)} in fix_deadline_days")
        if days is not None and (type(days) is not int or not 0 <= days <= MAX_DAYS):
            raise ValueError(f"fix_deadline_days.{level} has to be a whole number of days up to {MAX_DAYS}, "
                             "or null for no deadline")
    for field in ("data_types", "excluded_paths", "decisions"):
        entries = given.get(field, [])
        if not isinstance(entries, list) or len(entries) > MAX_ENTRIES:
            raise ValueError(f"{field} has to be a list of at most {MAX_ENTRIES} entries")
        for entry in entries:
            if not isinstance(entry, str) or not entry.strip() or len(entry) > MAX_LENGTH \
                    or any(unicodedata.category(c)[0] == "C" for c in entry):
                raise ValueError(f"{field} may only hold texts of 1 to {MAX_LENGTH} visible characters, "
                                 f"not {_shown(entry)}")
    paths = {field: [_path(field, entry) for entry in given[field]]
             for field in ("excluded_paths", "decisions") if field in given}
    return {**given, **{field: list(dict.fromkeys(entries)) for field, entries in paths.items()}}


def _path(field, entry):
    path = posixpath.normpath(entry)
    if entry.startswith(("/", "~")) or "\\" in entry or re.match(r"[A-Za-z]:", entry) or ".." in entry.split("/"):
        raise ValueError(f"{field} needs paths inside the repo, from its root and with /, not {_shown(entry)}")
    if "*" in entry:
        raise ValueError(f"{field} takes files and folders, not a pattern such as {_shown(entry)}")
    if path == ".":
        raise ValueError(f"{field} cannot name the whole repo")
    return path


def _shown(value):
    """A value of the file in a message: short, on one line and in quotes."""
    text = json.dumps(value)
    return text if len(text) <= 80 else text[:77] + "..."


def _read_text(path, limit):
    """Returns the text and what is wrong with it; one of them is None."""
    with path.open("rb") as file:
        data = file.read(limit + 1)
    if len(data) > limit:
        return None, f"larger than {limit // 1000} KB"
    try:
        return data.decode("utf-8-sig"), None
    except UnicodeDecodeError:
        return None, "not UTF-8 text"


# Decisions


def read_document(repo, file):
    """Returns the text of a decision document and why it cannot be used; one of them is None."""
    path = repo / file
    try:
        if any((repo / part).is_symlink() for part in _with_folders(file)):
            return None, "reached through a symbolic link"
        if not os.path.lexists(path):
            return None, "not found"
        if not path.is_file():
            return None, "not a regular file"
        return _read_text(path, MAX_DOCUMENT_BYTES)
    except (OSError, ValueError):
        return None, "cannot be read"


def _with_folders(file):
    parts = file.split("/")
    return ["/".join(parts[:count + 1]) for count in range(len(parts))]


def decision_texts(repo, profile):
    """The text of every decision document that can be read, by its path."""
    texts = {}
    for document in profile["decisions"]:
        text = None if document["problem"] else read_document(repo, document["file"])[0]
        if text is not None:
            texts[document["file"]] = text
    return texts


def find_quote(text, quote):
    """The line where the quote starts and its text, or None. Line breaks and spaces may differ."""
    words = [(word, number) for number, line in enumerate(text.split("\n"), 1) for word in line.split()]
    joined, quote = " ".join(word for word, _ in words), " ".join(quote.split())
    start = joined.find(quote)
    if start < 0:
        return None
    return words[joined.count(" ", 0, start)][1], quote
