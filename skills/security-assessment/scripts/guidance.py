"""Chooses the reference files that fit some code, so that a review and the finders load the same ones and no others.

A framework is recognised by a dependency file next to the code or in a folder above it, or by an import. The names come from the
assessed repo, and all they can do is add or leave out a file of this plugin.
"""
import re
from posixpath import dirname

PYTHON = (".py", ".pyw")
COMPONENTS = (".jsx", ".tsx")
JAVASCRIPT = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", *COMPONENTS)
MARKUP = (".html", ".vue", ".svelte", ".astro", ".ejs", ".hbs", ".jinja", ".jinja2", ".j2")
MANIFEST = re.compile(r"(?:^|/)(?:package\.json|pyproject\.toml|setup\.py|setup\.cfg|pipfile|[^/]*requirements[^/]*\.(?:txt|in)"
                      r"|requirements/[^/]+\.(?:txt|in))\Z", re.IGNORECASE)
MAX_TEXT = 200_000  # characters that are searched in one file


def _python_package(names):
    return re.compile(rf"(?im)(?:^|[\s\"'\[,])(?:{names})(?=[\s\"'\[<>=!~;,]|$)"), re.compile(rf"(?m)^\s{{0,40}}(?:from|import)\s{{1,8}}(?:{names})\b")


def _npm_package(names):
    return re.compile(rf"\"(?:{names})\"\s{{0,8}}:"), re.compile(rf"(?:\bfrom|\bimport|\brequire\()\s{{0,8}}[\"'](?:{names})(?:/[^\"']{{0,100}})?[\"']")


# (file, endings of the code it is for, how a dependency file names the framework, how code imports it)
FRAMEWORKS = [
    ("code/fastapi.md", PYTHON, *_python_package("fastapi|starlette")),
    ("code/django.md", (*PYTHON, *MARKUP), *_python_package("django|djangorestframework|rest_framework")),
    ("code/flask.md", (*PYTHON, *MARKUP), *_python_package("flask")),
    ("code/node.md", tuple(ending for ending in JAVASCRIPT if ending not in COMPONENTS), *_npm_package(
        r"express|fastify|koa|hono|restify|@hapi/hapi|@nestjs/core|(?:node:)?(?:http|https|fs|fs/promises|child_process|net|vm)")),
    ("code/nextjs.md", JAVASCRIPT, *_npm_package("next")),
    ("code/react.md", COMPONENTS, *_npm_package("react|react-dom")),
]
LANGUAGES = [("code/python.md", PYTHON), ("code/typescript.md", JAVASCRIPT)]


def for_code(files, all_files, read):
    """The files under references/ for the language and the frameworks of `files`.

    `all_files` are the paths where dependency files are looked for, and `read` gives the text of a path, or "".
    """
    files = [file for file in files if file.lower().endswith((*PYTHON, *JAVASCRIPT, *MARKUP))]
    found = [name for name, endings in LANGUAGES if any(file.lower().endswith(endings) for file in files)]
    manifests = {}
    for path in all_files:
        if MANIFEST.search(path):
            folder = dirname(path)
            manifests.setdefault(dirname(folder) if folder.rpartition("/")[2] == "requirements" else folder, []).append(path)
    texts = {}

    def text(path):
        if path not in texts:
            texts[path] = read(path)[:MAX_TEXT]
        return texts[path]

    for name, endings, dependency, imported in FRAMEWORKS:
        own = [file for file in files if file.lower().endswith(endings)]
        near = {manifest for folder in {parent for file in own for parent in _parents(file)} for manifest in manifests.get(folder, ())}
        if any(dependency.search(text(manifest)) for manifest in sorted(near)) or any(imported.search(text(file)) for file in own):
            found.append(name)
    return found


def reader(folder):
    """Reads files of a folder as text. What cannot be read is empty: it only decides which guidance comes along."""
    def read(path):
        place = folder / path
        try:
            if place.is_symlink():
                return ""
            with place.open("rb") as file:
                return file.read(MAX_TEXT).decode("utf-8", "replace")
        except OSError:
            return ""
    return read


def _parents(file):
    folder = dirname(file)
    while folder:
        yield folder
        folder = dirname(folder)
    yield ""


def for_review(files, kinds, perspectives_by_kind, all_files, read):
    """What a review reads: always the same two, then by the kinds of places in the changed files, then by language and framework."""
    perspectives = dict.fromkeys(name for kind in sorted(kinds) for name in perspectives_by_kind[kind])
    return ["ai-generated-code.md", "severity.md", *(f"perspectives/{name}.md" for name in perspectives), *for_code(files, all_files, read)]
