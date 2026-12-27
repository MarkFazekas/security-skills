"""Which packages a repo pins to one version, read from its dependency files as text.

A probe may only fetch what the assessed application itself uses, so a range, a URL or a path is
no pin. The files are not trusted: every pattern has bounded repeats, and nothing is run.
"""
import json
import re

ACCEPTED = {
    "python": "name==version or name[extra]==version, such as pyjwt[crypto]==2.10.1",
    "node": "name@version or @scope/name@version, such as marked@4.0.1",
}
PYTHON_NAME = r"[A-Za-z0-9][\w.-]{0,100}"
PYTHON_VERSION = r"\d[\w.+!-]{0,50}"
NODE_NAME = r"(?:@[\w.-]{1,100}/)?[A-Za-z0-9_][\w.-]{0,100}"
NODE_VERSION = r"\d{1,9}\.\d{1,9}\.\d{1,9}(?:[-+][\w.+-]{1,50})?"
# What every installer reads as a version. A date in a settings table can look like one too.
PLAIN_VERSION = re.compile(r"\d{1,9}(?:\.\d{1,9}){0,6}(?:(?:a|b|rc)\d{1,9})?(?:\.post\d{1,9})?(?:\.dev\d{1,9})?(?:\+[\w.]{1,40})?", re.ASCII)
EXTRAS = r"\[[\w., -]{0,200}\]"

ARGUMENTS = {
    # What follows the version in a requirements file, a marker or hashes, does not matter here.
    "python": re.compile(rf"({PYTHON_NAME})\s{{0,5}}({EXTRAS})?\s{{0,5}}==\s{{0,5}}({PYTHON_VERSION})"
                         r"(?:\s{0,5};[^\n]{0,500}|\s{1,5}(?:\\|--hash=)[^\n]{0,2000})?", re.ASCII),
    "node": re.compile(rf"({NODE_NAME})()@({NODE_VERSION})", re.ASCII),
}

COMMENT = re.compile(r"(?m)(?:^|(?<=\s))#.*$")
# flask==3.1.0, "PyJWT[crypto] == 2.10.1; python_version > '3.8'"
REQUIREMENT = re.compile(rf"(?<![\w.@/\[-])({PYTHON_NAME})\s{{0,5}}(?:{EXTRAS})?\s{{0,5}}={{2,3}}\s{{0,5}}({PYTHON_VERSION})(?![\w.*+!-])", re.ASCII)
# pyjwt = "2.10.1", pyjwt = { version = "==2.10.1", extras = ["crypto"] }
TOML_ENTRY = re.compile(rf"""(?m)^\s{{0,20}}"?({PYTHON_NAME})"?\s{{0,5}}=\s{{0,5}}(?:\{{[^}}\n]{{0,300}}?\bversion\s{{0,5}}=\s{{0,5}})?["']={{0,3}}\s?({PYTHON_VERSION})["']""", re.ASCII)
# The tables of uv.lock, poetry.lock, pdm.lock and pylock.toml
TOML_TABLE = re.compile(rf"""\bname\s{{0,5}}=\s{{0,5}}"({PYTHON_NAME})"\s{{0,5}},?\s{{1,5}}version\s{{0,5}}=\s{{0,5}}"({PYTHON_VERSION})\"""", re.ASCII)

PNPM = re.compile(rf"""(?m)^\s{{1,20}}['"]?/?({NODE_NAME})[@/]({NODE_VERSION})(?=['":(_])""", re.ASCII)
YARN = re.compile(rf"""(?m)^"?({NODE_NAME})@[^\n]{{1,1000}}:\s{{0,5}}\n\s{{1,10}}version:?\s{{1,5}}"?({NODE_VERSION})"?\s""", re.ASCII)
QUOTED = re.compile(rf"""["']({NODE_NAME})@({NODE_VERSION})(?=["'(_])""", re.ASCII)


def parse(language, argument):
    """The name, the extras and the version of a package argument, or None when it has another form."""
    match = ARGUMENTS[language].fullmatch(argument.strip())
    return match and (match[1], "".join((match[2] or "").split()), match[3])


def normal(language, name):
    """PyJWT, py_jwt and py.jwt can name one package in Python; npm tells such names apart."""
    return re.sub(r"[-_.]+", "-", name).lower() if language == "python" else name


def pinned(language, files):
    """The versions by normal name that these files, { path: text }, pin."""
    found = {}
    for path, text in files.items():
        name = path.rpartition("/")[2].lower()
        for package, version in (_python if language == "python" else _node)(name, text):
            found.setdefault(normal(language, package), set()).add(version)
    return found


def _python(file, text):
    if file == "pipfile.lock":
        sections = _json(text).values()
        return [(name, entry["version"].lstrip("=")) for section in sections if isinstance(section, dict)
                for name, entry in section.items() if isinstance(entry, dict) and isinstance(entry.get("version"), str)]
    if file.endswith(".lock") or file.startswith("pylock"):
        return TOML_TABLE.findall(text)
    text = COMMENT.sub("", text)
    return REQUIREMENT.findall(text) + (TOML_ENTRY.findall(text) if file in ("pyproject.toml", "pipfile") else [])


def _node(file, text):
    if file in ("package-lock.json", "npm-shrinkwrap.json"):
        return list(_locked(_json(text)))
    if file == "package.json":
        return [(name, version.lstrip("=v")) for kind in ("dependencies", "devDependencies", "optionalDependencies")
                for name, version in _entries(_json(text), kind)
                if isinstance(version, str) and re.fullmatch(rf"[=v]?{NODE_VERSION}", version, re.ASCII)]
    if file == "pnpm-lock.yaml":
        return PNPM.findall(text)
    if file == "yarn.lock":
        return YARN.findall(text)
    return QUOTED.findall(text) if file in ("bun.lock", "deno.lock") else []


def _locked(data):
    for path, entry in _entries(data, "packages"):
        if "node_modules/" in path and isinstance(entry, dict):
            yield str(entry.get("name") or path.rpartition("node_modules/")[2]), str(entry.get("version"))
    waiting = [data]  # before version 2 of the format, dependencies nest
    while waiting:
        for name, entry in _entries(waiting.pop(), "dependencies"):
            if isinstance(entry, dict):
                yield name, str(entry.get("version"))
                waiting.append(entry)


def _entries(data, name):
    entries = data.get(name) if isinstance(data, dict) else None
    return entries.items() if isinstance(entries, dict) else ()


def _json(text):
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}
