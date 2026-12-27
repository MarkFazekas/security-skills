"""Takes secret values and local paths out of everything an assessment writes.

Agents are told to leave secrets out; this is the check that does not depend on them. It
is best effort: it knows common token formats, values assigned to names such as
"password", and every place where such a value is repeated. A long random string alone is
left as it is, because it is more often a hash or an ID.

The text is not trusted, so every pattern has bounded repeats.
"""
import re
from pathlib import Path

MARK = "[redacted]"
MAX_VALUES = 2_000
MAX_SOURCE = 5_000_000  # characters of source files, in total

TOKENS = re.compile(r"""
    -----BEGIN[ ][A-Z ]{0,30}PRIVATE[ ]KEY(?:[ ]BLOCK)?-----
        (?:(?!-----)[\s\S]){0,20000}(?:-----END[ ][A-Z ]{0,40}-----)?
  | (?<![A-Za-z0-9_-])(?:
        (?:AKIA|ASIA)[A-Z0-9]{16}
      | gh[pousr]_[A-Za-z0-9]{30,255}
      | github_pat_[A-Za-z0-9_]{30,255}
      | gl(?:pat|ptt|dt|rt|cbt)-[\w.-]{20,255}
      | xox[a-z]-[\w-]{10,255}
      | xapp-[\w-]{20,255}
      | sk-(?=[\w-]{0,250}\d)[\w-]{20,255}
      | (?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{10,255}
      | whsec_[A-Za-z0-9+/=]{20,255}
      | AIza[\w-]{30,60}
      | GOCSPX-[\w-]{20,60}
      | ya29\.[\w-]{20,2000}
      | npm_[A-Za-z0-9]{30,60}
      | pypi-[\w-]{40,500}
      | hf_[A-Za-z0-9]{30,60}
      | do[oprs]_v1_[a-f0-9]{40,80}
      | shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}
      | SG\.[\w-]{16,40}\.[\w-]{16,80}
      | eyJ[\w-]{8,4000}\.eyJ[\w-]{4,8000}\.[\w-]{0,2000}
    )
  | (?<=hooks\.slack\.com/services/)[\w/]{20,100}
""", re.VERBOSE)

SECRET_NAME = (r"(?:password|passwd|passphrase|passcode|pwd|secret|token|credentials?|dsn"
               r"|(?:api|access|secret|private|signing|encryption|auth|account|master|storage|jwt|hmac)[_-]?key)"
               r"(?:[_-]?(?:base|value|default|dev|test|prod|old|new|hash|salt|\d{1,3}))?")
# In quotes, which are escaped when the code stands inside a string.
VALUE = r"""(?P<escape>\\?)(?P<quote>["'`])(?P<value>(?:(?!(?P=quote)|\\|\n).|\\.){4,2000}?)(?P=escape)(?P=quote)"""

# Each has a group "value"; the rest of the match stays.
ASSIGNED = [re.compile(pattern) for pattern in [
    # password = "x", "password": "x", password: str = "x", env.PASSWORD || "x", password == "x"
    rf"""(?i){SECRET_NAME}\\?["']?\]?\s{{0,8}}(?::\s{{0,4}}[\w.\[\]| ]{{1,40}}=|={{1,3}}|!={{1,2}}|:=?|=>|\|\||\?\?)"""
    rf"""\s{{0,8}}\(?[rbuf]{{0,2}}{VALUE}""",
    # getenv("PASSWORD", "x"), set("password", "x")
    rf"""(?i){SECRET_NAME}["']\s{{0,8}},\s{{0,8}}(?:default\s{{0,4}}=\s{{0,4}})?[rbuf]{{0,2}}{VALUE}""",
    # PASSWORD=x in .env files and shell scripts, PASSWORD: x in YAML
    r"""\b[A-Z0-9_]{0,60}(?:PASSWORD|PASSWD|PASSPHRASE|PWD|SECRET|TOKEN|CREDENTIALS?|DSN"""
    r"""|(?:API|ACCESS|SECRET|PRIVATE|SIGNING|ENCRYPTION|AUTH|ACCOUNT|MASTER|JWT)_KEY)(?:_BASE|_\d{1,3})?"""
    r"""(?:=|:[ ]{1,4})(?P<value>[^\s"'`,;)\\]{4,2000})""",
    # password=x, password: x
    rf"""(?i){SECRET_NAME}\s?[:=]\s?(?P<value>(?=[^\s"'`,;&]{{0,200}}\d)(?=[^\s"'`,;&]{{0,200}}[a-z])"""
    r"""[^\s"'`,;&()\[\]{}<>\\]{6,2000})(?=[\s"'`,;&)\]{}<>\\]|\Z)""",
    # scheme://user:x@host
    r"""(?i)\b[a-z][a-z0-9+.-]{1,20}://[^\s/:@"'`]{0,200}:(?P<value>[^\s/@"'`]{1,500})(?=@)""",
    r"""(?i)\bauthorization\\?["']?\s{0,4}[:=]\s{0,4}\\?["'`]?(?:bearer|basic|token)\s{1,4}(?P<value>[\w.+/=~-]{4,4000})""",
    r"""(?i)\b(?:bearer|basic)\s{1,4}(?P<value>(?=[\w.+/~-]{0,200}[\d=])[\w.+/~-]{12,4000}={0,2})""",
]]
HARMLESS = re.compile(
    r"(?i)(?:none|null|nil|true|false|undefined|str(?:ing)?|bytes|int|any|final|optional|required|empty"
    r"|\W*(?:password|passwd|secret|token|credentials?|api[_-]?key|dsn)\W*|[*x.]+)\Z")
PLACEHOLDER = re.compile(r"[$#%]?\{[^{}]{0,200}\}|\$\w{1,100}|%\(\w{1,100}\)s|%s|<[^<>]{1,100}>")
CODE_REFERENCE = re.compile(r"[A-Za-z_]\w{0,100}(?:(?:\.[A-Za-z_]\w{0,100})+|.{0,2000}[(\[].{0,2000})\Z")


PLUGIN = Path(__file__).resolve().parent.parent.parent.parent


def cleaner_for(repo):
    return Cleaner(repo, [(PLUGIN, "[plugin]/")])


class Cleaner:
    """Cleans text of one assessment. Values that `learn` meets are removed wherever they are repeated."""

    def __init__(self, repo, folders=()):
        self.values = set()
        self.unread = MAX_SOURCE
        self.repeated = None
        # The repo first: it is usually inside the home folder.
        named = [(repo, ""), *folders, (Path.home(), "~/")]
        self.paths = [
            (re.compile(rf"(?<![\w.~-]){re.escape(str(path))}(/|(?![\w-]|\.\w))"), name)
            for path, name in named if len(Path(path).parts) > 1
        ]

    def learn(self, text):
        text = text[:self.unread]
        self.unread -= len(text)
        for pattern in ASSIGNED:
            for match in pattern.finditer(text):
                if is_secret(match) and len(self.values) < MAX_VALUES:
                    self.values.add(match["value"])
        self.repeated = None

    def text(self, text):
        text = self.tokens(text)
        for pattern in ASSIGNED:
            text = pattern.sub(_without_value, text)
        if self.values:
            self.repeated = self.repeated or _repeats(self.values)
            text = self.repeated.sub(MARK, text)
        return text

    def lines(self, text):
        """The clean lines of a file, each with its own number: a key over several lines leaves empty ones."""
        return self.text(TOKENS.sub(lambda match: MARK + "\n" * match[0].count("\n"), text)).split("\n")

    def tokens(self, text):
        """Only what cannot be anything else than a secret or a local path; for file names."""
        text = TOKENS.sub(MARK, text)
        for pattern, name in self.paths:
            text = pattern.sub(lambda match, name=name: name if match[1] else name.rstrip("/") or ".", text)
        return text


def is_secret(match):
    value = match["value"]
    if MARK in value or HARMLESS.match(value):
        return False
    if "quote" not in match.groupdict() and CODE_REFERENCE.match(value):
        return False
    rest = PLACEHOLDER.sub("", value)
    return rest == value or bool(re.search(r"\d", rest))


def _without_value(match):
    if not is_secret(match):
        return match[0]
    start, end = (position - match.start() for position in match.span("value"))
    return match[0][:start] + MARK + match[0][end:]


def _repeats(values):
    """A value that could be an ordinary word is only taken out where it stands in quotes."""
    ordinary, distinctive = [], []
    for value in sorted(values, key=lambda v: (-len(v), v)):
        mixed = re.search(r"\d", value) and re.search(r"[A-Za-z]", value)
        clear = len(value) >= 6 and mixed or len(value) >= 16
        (distinctive if clear else ordinary).append(re.escape(value))
    patterns = []
    if distinctive:
        patterns.append(rf"(?<![A-Za-z0-9])(?:{'|'.join(distinctive)})(?![A-Za-z0-9])")
    if ordinary:
        patterns.append(rf"""(?<=["'`])(?:{'|'.join(ordinary)})(?=["'`])""")
    return re.compile("|".join(patterns))
