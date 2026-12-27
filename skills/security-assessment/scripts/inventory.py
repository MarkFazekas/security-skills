#!/usr/bin/env python3
"""Lists the security-relevant items of a repo as JSON.

Usage: python3 -E inventory.py REPO

Assessed code is only read as text and parsed; it is never run or imported.
The format is described in docs/formats.md.
"""
import argparse
import ast
import hashlib
import json
import os
import sys
import warnings
from collections import Counter
from pathlib import Path

VERSION = 1

# The perspective whose finder checks each kind of item.
PERSPECTIVE_BY_KIND = {
    "regex": "resource-exhaustion",
}

# Third-party and generated code. Reported as not read, except for Git's own data.
SKIPPED_FOLDERS = {"node_modules", "site-packages", ".venv", "venv", "__pycache__"}

REGEX_MODULES = {"re", "regex"}
REGEX_FUNCTIONS = {
    "compile", "match", "fullmatch", "search", "sub", "subn", "split", "findall", "finditer",
}
REGEX_ARGUMENTS = {"pattern", "regex"}


def python_items(source):
    """Yields (kind, line, text) for each item in Python source code.

    The text identifies the item within its file and does not depend on its line.
    """
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # the assessed code's own syntax warnings
        tree = ast.parse(source)
    modules, functions = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(a.asname or a.name for a in node.names if a.name in REGEX_MODULES)
        elif isinstance(node, ast.ImportFrom) and node.module in REGEX_MODULES:
            for alias in node.names:
                if alias.name == "*":
                    functions.update(REGEX_FUNCTIONS)
                elif alias.name in REGEX_FUNCTIONS:
                    functions.add(alias.asname or alias.name)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and _is_regex(node, modules, functions):
            yield "regex", node.lineno, ast.unparse(node)


def _is_regex(call, modules, functions):
    target = call.func
    if isinstance(target, ast.Name) and target.id in functions:
        return True
    if (
        isinstance(target, ast.Attribute)
        and target.attr in REGEX_FUNCTIONS
        and isinstance(target.value, ast.Name)
        and target.value.id in modules
    ):
        return True
    return any(
        k.arg in REGEX_ARGUMENTS
        and isinstance(k.value, ast.Constant)
        and isinstance(k.value.value, str)
        for k in call.keywords
    )


# File name ending -> function that yields the items in such a file.
READERS = {".py": python_items}


def take_inventory(repo):
    repo = Path(repo).resolve()
    items, not_read = [], []

    def skip(path, reason):
        not_read.append({"path": path.relative_to(repo).as_posix(), "reason": reason})

    def folder_error(error):
        skip(Path(error.filename), "folder cannot be opened")

    for folder, subfolders, names in os.walk(repo, onerror=folder_error):
        folder = Path(folder)
        for name in list(subfolders):
            if name == ".git":
                subfolders.remove(name)
            elif name in SKIPPED_FOLDERS:
                subfolders.remove(name)
                skip(folder / name, "third-party or generated code")
            elif (folder / name).is_symlink():
                skip(folder / name, "symbolic link")
        for name in names:
            path = folder / name
            reader = READERS.get(path.suffix)
            if reader is None:
                continue
            if path.is_symlink() or not path.is_file():
                skip(path, "not a regular file")
                continue
            try:
                found = list(reader(path.read_bytes()))
            except (OSError, SyntaxError, ValueError, RecursionError, MemoryError) as error:
                skip(path, f"cannot be parsed ({type(error).__name__})")
                continue
            items.extend(_with_ids(path.relative_to(repo).as_posix(), found))
    return {
        "format": "security-assessment/inventory",
        "version": VERSION,
        "items": sorted(items, key=lambda i: (i["file"], i["line"], i["id"])),
        "not_read": sorted(not_read, key=lambda n: n["path"]),
    }


def _with_ids(file, found):
    """Identical items in one file are told apart by their order."""
    seen = Counter()
    for kind, line, text in sorted(found):
        seen[kind, text] += 1
        key = json.dumps([kind, file, text, seen[kind, text]])
        yield {
            "id": f"{kind}-{hashlib.sha256(key.encode()).hexdigest()[:10]}",
            "kind": kind,
            "file": file,
            "line": line,
            "perspective": PERSPECTIVE_BY_KIND[kind],
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("repo", type=Path)
    repo = parser.parse_args().repo
    if not repo.is_dir():
        parser.error(f"not a folder: {repo}")
    json.dump(take_inventory(repo), sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
