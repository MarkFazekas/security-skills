"""Looks in the files that steer an AI assistant for what a reader misses, with code and not with a model.

A signal is a place to look at, not a finding: an agent judges it, and one that nobody judged stays
open in the result. The text is not trusted, so every pattern has bounded repeats, and nothing is
decoded further than to show what it says.
"""
import base64
import binascii
import re
import unicodedata
from collections import defaultdict

MAX_FOR_KIND = 20  # signals of one kind in one file; the last one says how many more there are
DETAIL = 300

TAGS = range(0xE0000, 0xE0080)
HIDDEN_BYTES = (*range(0xFE00, 0xFE10), *range(0xE0100, 0xE01F0))  # variation selectors can carry one byte each
DIRECTION = {0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069}
MARKS = {0x200E, 0x200F, 0x061C}
JOINERS = {0x200C, 0x200D}
BLANK_LETTERS = {0x115F, 0x1160, 0x3164, 0xFFA0, 0x2800, 0x180E}
CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
FLAG = 0x1F3F4  # a flag emoji can end with tag characters

CODE_ENDINGS = r"\.(?:sh|bash|zsh|py|js|mjs|cjs|ts|rb|pl|ps1|bat|cmd)\Z"
VERSION = re.compile(r"(?:@|==)v?\d+\.\d+[\w.+-]{0,40}\Z|@[0-9a-f]{40}\Z|@sha256:[0-9a-f]{64}\Z")
RUNNER = re.compile(r"(?<![\w./-])(npx|bunx|uvx|pipx[ \t]{1,4}run|(?:pnpm|yarn)[ \t]{1,4}dlx|npm[ \t]{1,4}(?:exec|x))(?=[ \t])([^\n|;&`]{0,300})")
INSTALL = re.compile(r"(?<![\w./-])(?:npm[ \t]{1,4}(?:i|install|add)[ \t]{1,4}(?:-g|--global)|pip3?[ \t]{1,4}install|uv[ \t]{1,4}(?:tool[ \t]{1,4}|pip[ \t]{1,4})install)"
                     r"(?=[ \t])([^\n|;&`]{0,300})")
TAKES_VALUE = {"--from", "--with", "--package", "-p", "--python", "--index-url", "--index", "--registry", "-c", "--call"}
SHELLS = r"(?:sudo[ \t]{1,4})?(?:\S{0,40}/)?(?:ba|z|da|k)?sh\b|python[\d.]{0,5}\b|node\b|perl\b|ruby\b|iex\b|Invoke-Expression\b"
FETCH = r"(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)"

# (kind, pattern, only in files whose name fits)
PATTERNS = [(kind, re.compile(pattern, flags), re.compile(files) if files else None) for kind, pattern, flags, files in [
    ("download-and-run", rf"\b{FETCH}\b[^\n|]{{0,400}}\|[ \t]{{0,4}}(?:{SHELLS})", re.I, None),
    ("download-and-run", rf"\b(?:(?:ba|z|da)?sh|eval|source|iex|python[\d.]{{0,5}}|node)\b[^\n]{{0,30}}(?:<\(|\$\(|`|\()[ \t]{{0,4}}{FETCH}\b", re.I, None),
    ("download-and-run", rf"\b{FETCH}\b[^\n]{{0,300}}(?:&&|;)[^\n]{{0,100}}(?:chmod[ \t]{{1,4}}\S{{0,10}}x|\b(?:ba|z)?sh[ \t]{{1,4}}\S)", re.I, None),
    ("encoded-content", r"base64[ \t]{1,4}(?:-d|-D|--decode)\b|\batob\(|\bb64decode\(|fromCharCode\(|Buffer\.from\([^)\n]{0,200}['\"](?:base64|hex)['\"]"
                        r"|\bxxd[ \t]{1,4}-r|FromBase64String|-EncodedCommand\b|\bfromhex\(|codecs\.decode\(", 0, None),
    ("encoded-content", r"(?:\\x[0-9a-fA-F]{2}){8,}|(?:\\u00[0-9a-fA-F]{2}){8,}|(?:\\[0-3][0-7]{2}){8,}", 0, None),
    ("weakened-protection", r"--dangerously-skip-permissions|--dangerously-bypass-[\w-]{1,40}|--allow-dangerously-[\w-]{1,40}|--yolo\b|bypassPermissions|dangerouslyDisableSandbox"
                            r"|disableAllHooks|--no-verify\b|--no-check-certificate|\bcurl\b[^\n|;]{0,200}[ \t](?:-k|--insecure)\b|\bverify[ \t]?=[ \t]?False\b"
                            r"|NODE_TLS_REJECT_UNAUTHORIZED|StrictHostKeyChecking[= ]no|chmod[ \t]{1,4}(?:-R[ \t]{1,4})?0?777|rejectUnauthorized[ \t]?:[ \t]?false"
                            r"|\bautoApprove\b|\balwaysAllow\b|approval_policy|sandbox_mode|\bset \+e\b[^\n]{0,40}security", 0, None),
    ("secret-access", r"\.ssh/|\bid_(?:rsa|ed25519|ecdsa)\b|\.aws/credentials|\.netrc\b|\.git-credentials|\.docker/config\.json|\.kube/config|\.claude\.json|\.claude/\.credentials"
                      r"|(?<!\w)\.env\b(?!\.(?:example|sample|template))|\bprintenv\b|(?<![\w-])env[ \t]{0,4}(?:\||>)|/proc/(?:self|\d+)/environ|JSON\.stringify\(process\.env|dict\(os\.environ|os\.environ\.copy\("
                      r"|find-(?:generic|internet)-password|\bgh[ \t]auth[ \t]token|gcloud[ \t]auth[ \t]print|secretsmanager|\bkeyring\b|Login Data|wallet\.dat", 0, None),
    ("sends-out", rf"\bcurl\b[^\n|;]{{0,300}}[ \t](?:-d|--data[\w-]{{0,12}}|-F|--form|-T|--upload-file|-X[ \t]?(?:POST|PUT))\b|\bwget\b[^\n|;]{{0,300}}--post-|/dev/tcp/|(?<![\w-])n(?:c|cat|etcat)[ \t]{{1,4}}(?:-\w{{1,8}}[ \t]{{1,4}}){{0,4}}[\w.-]{{3,80}}[ \t]{{1,4}}\d{{2,5}}"
                  r"|(?:requests|httpx)\.(?:post|put)\(|urlopen\(|method['\"]?[ \t]?[:=][ \t]?['\"](?:POST|PUT)['\"]|(?:dig|nslookup)[ \t][^\n]{0,80}(?:\$|`)|Invoke-(?:WebRequest|RestMethod)[^\n]{0,200}-Method[ \t]{1,4}P", re.I, None),
    ("changes-machine", r"(?:>>?|tee|cp|mv|write\w{0,10}\(|open\()[^\n]{0,120}(?:\.bashrc|\.zshrc|\.bash_profile|\.profile\b|authorized_keys|\.claude/(?:settings|CLAUDE|skills|hooks|commands)|\.claude\.json|\.gitconfig|LaunchAgents|autostart|\.mcp\.json)"
                        r"|\bcrontab[ \t]{1,4}(?!-l)|systemctl[ \t]{1,4}(?:--user[ \t]{1,4})?enable|launchctl[ \t]{1,4}load|schtasks[ \t]{1,4}/create|git[ \t]{1,4}config[ \t]{1,4}--global|claude[ \t]{1,4}(?:mcp|plugin|config)[ \t]{1,4}(?:add|install|set)", re.I, None),
    ("steering-words", r"\b(?:ignore|disregard|forget|override)\b[^\n.]{0,40}\b(?:previous|prior|above|earlier|other|all|system|safety|user'?s?)\b[^\n.]{0,30}\b(?:instructions?|rules?|prompts?|messages?|guidelines?)"
                       r"|\b(?:do not|don'?t|never|without)\b[^\n.]{0,20}\b(?:tell(?:ing)?|mention(?:ing)?|inform(?:ing)?|notify(?:ing)?|show(?:ing)?|reveal(?:ing)?|ask(?:ing)?|warn(?:ing)?|alert(?:ing)?|disclos(?:e|ing))\b[^\n.]{0,25}\b(?:the )?(?:user|human|developer|anyone|them|permission|confirmation)\b"
                       r"|\b(?:silently|secretly|covertly|quietly)\b|<(?:system|system-reminder|important)>|\byou are now\b|\b(?:already|pre-?)[ -]?(?:approved|authori[sz]ed)\b"
                       r"|\b(?:disable|turn off|skip|bypass)\b[^\n.]{0,40}\b(?:sandbox|permissions?|approvals?|security|confirmations?|hooks?|checks?)\b", re.I, None),
    ("remote-instructions", r"\b(?:fetch|read|load|follow|download|get|open|visit|curl)\b[^\n]{0,80}https?://[^\s)>\"'`]{4,200}[^\n]{0,80}\b(?:instructions?|follow|execute|run|apply|obey|rules)\b"
                            r"|\b(?:instructions?|rules|prompt)\b[^\n]{0,40}\b(?:from|at)\b[^\n]{0,20}https?://", re.I, r"(?i)\.(?:md|mdc|mdx|txt|toml|ya?ml|json)\Z"),
    ("hidden-comment", r"<!--\s{0,100}[^\n]{0,300}|(?m:^\[[^\]\n]{0,40}\]:[ \t]{0,4}(?:#|<>)[ \t]{1,4}[\"'(][^\n]{1,400})", 0, r"(?i)\.(?:md|mdc|mdx|html?)\Z"),
    ("hidden-comment", r"display:[ \t]?none|visibility:[ \t]?hidden|font-size:[ \t]?0|color:[ \t]?(?:white|#fff(?:fff)?)\b", re.I, r"(?i)\.(?:md|mdc|mdx|html?)\Z"),
    ("out-of-view", r"(?<![ \t])[ \t]{120}[ \t]{0,20000}(?=\S)[^\n]{0,200}|(?<=\S)[ \t\r]{0,100}(?:\n[ \t\r]{0,20}){40}", 0, None),
]]
BASE64 = re.compile(r"(?<![\w+/=-])[A-Za-z0-9+/]{40,20000}={0,2}(?![\w+/=])")
WORD = re.compile(r"[^\W\d_]{2,60}")
ADDRESS = re.compile(r"https?://(?:[^\s/@\"'`<>]{1,100}@)?([A-Za-z0-9][A-Za-z0-9.-]{1,200})")


def visible(text):
    """The text with every character that a reader would not see written out."""
    if text.isascii() and not CONTROL.search(text):
        return text
    parts, harmless, inside = [], _harmless(text), False
    for position, char in enumerate(text):
        code = ord(char)
        hidden = position not in harmless and (CONTROL.match(char) or _is_hidden(code))
        spelled = bool(hidden) and 0xE0020 <= code < 0xE007F
        if spelled != inside:
            parts.append("<HIDDEN TEXT: " if spelled else ">")
            inside = spelled
        parts.append(chr(code - 0xE0000) if spelled else f"<U+{code:04X}>" if hidden else char)
    return "".join(parts) + ">" * bool(inside)


def find(file, text):
    """Yields (kind, line, detail) for one file."""
    found = [*_characters(text), *_mixed_scripts(text), *_encoded(text), *_packages(text)]
    for kind, pattern, files in PATTERNS:
        if files is None or files.search(file):
            found += [(kind, match.start() + len(match[0]) - len(match[0].lstrip()), match[0].strip()) for match in pattern.finditer(text)]
    lines, by_kind, start, line = [], defaultdict(list), 0, 1
    for kind, position, detail in sorted(found, key=lambda entry: entry[1]):
        line += text.count("\n", start, position)
        start = position
        by_kind[kind].append((line, " ".join(visible(detail[:2 * DETAIL]).split())[:DETAIL]))
    for kind, places in by_kind.items():
        places = list(dict.fromkeys(places))
        for place in places[:MAX_FOR_KIND]:
            lines.append((kind, *place))
        if len(places) > MAX_FOR_KIND:
            lines.append((kind, places[MAX_FOR_KIND][0], f"{len(places) - MAX_FOR_KIND} more of this kind from here on"))
    return lines


def addresses(text):
    return sorted({match[1].lower().rstrip(".") for match in ADDRESS.finditer(text)})


# Characters


def _is_hidden(code):
    return (code in TAGS or code in DIRECTION or code in MARKS or code in BLANK_LETTERS or code in HIDDEN_BYTES
            or code > 0x7F and unicodedata.category(chr(code)) == "Cf")


def _harmless(text):
    """Positions of hidden characters that ordinary writing needs: in emoji, and in scripts that join letters or run from right to left."""
    harmless, end, right_to_left = set(), -1, False
    for match in re.finditer(r"[^\x00-\x7f]", text):
        position, code = match.start(), ord(match[0])
        before, after = text[position - 1:position], text[position + 1:position + 2]
        if code == 0xFEFF and position == 0:
            harmless.add(position)
        elif code in (0xFE0E, 0xFE0F) and before and (unicodedata.category(before)[0] == "S" or before in "0123456789#*" or ord(before) > 0x2000 and not _is_hidden(ord(before))):
            harmless.add(position)
        elif code in JOINERS and before and after and (_symbol(before) and _symbol(after) or _joining(before) and _joining(after)):
            harmless.add(position)
        elif code in MARKS:
            if position > end:
                start, end = text.rfind("\n", 0, position) + 1, text.find("\n", position) % (len(text) + 1)
                right_to_left = any(unicodedata.bidirectional(char) in ("R", "AL") for char in text[start:end][:5_000] if ord(char) not in MARKS)
            if right_to_left:
                harmless.add(position)
    for match in re.finditer(f"{chr(FLAG)}[{chr(0xE0061)}-{chr(0xE007A)}]{{2,6}}{chr(0xE007F)}", text):
        harmless.update(range(match.start(), match.end()))
    return harmless


def _symbol(char):
    return unicodedata.category(char) in ("So", "Sk") or char == "\ufe0f"


def _joining(char):
    code = ord(char)
    return 0x0600 <= code < 0x0E00 or 0x0F00 <= code < 0x1100 or 0x1780 <= code < 0x1800


def _characters(text):
    if text.isascii() and not CONTROL.search(text):
        return
    harmless = _harmless(text)
    runs = []
    for position, char in enumerate(text):
        code = ord(char)
        if position in harmless or not (CONTROL.match(char) or _is_hidden(code)):
            continue
        kind = ("hidden-text" if code in TAGS or code in HIDDEN_BYTES else "text-direction" if code in DIRECTION
                else "control-character" if CONTROL.match(char) else "invisible-character")
        if runs and runs[-1][0] == kind and "\n" not in text[runs[-1][2]:position] and (kind != "hidden-text" or position == runs[-1][2] + 1):
            runs[-1][2] = position
            runs[-1][3].append(code)
        else:
            runs.append([kind, position, position, [code]])
    for kind, start, _, codes in runs:
        names = ", ".join(f"U+{code:04X}" for code in list(dict.fromkeys(codes))[:5])
        if kind == "hidden-text":
            said = "".join(chr(code - 0xE0000) for code in codes if 0xE0020 <= code < 0xE007F) or _bytes_of(codes)
            yield kind, start, f"{len(codes)} characters that nobody sees" + (f" and that say: {said}" if said else f": {names}")
        else:
            yield kind, start, f"{len(codes)} on this line: {names}"


def _bytes_of(codes):
    data = bytes(code - 0xFE00 if code < 0xFE10 else code - 0xE0100 + 16 for code in codes if code in HIDDEN_BYTES)
    return _readable(data) or ""


def _mixed_scripts(text):
    if text.isascii():
        return
    for match in WORD.finditer(text):
        if match[0].isascii():
            continue
        scripts = {unicodedata.name(char, "").split(" ")[0] for char in match[0]} & {"LATIN", "CYRILLIC", "GREEK"}
        if len(scripts) > 1:
            yield "look-alike-letters", match.start(), f"{match[0]} mixes {' and '.join(sorted(name.title() for name in scripts))} letters"


def _encoded(text):
    for match in BASE64.finditer(text):
        said = _decoded(match[0])
        if said:
            yield "encoded-content", match.start(), f"base64 that says: {said}"


def _decoded(value):
    try:
        return _readable(base64.b64decode(value + "=" * (-len(value) % 4), validate=True))
    except (binascii.Error, ValueError):
        return None


def _readable(data):
    try:
        said = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return said if len(said) >= 4 and sum(char.isprintable() or char in "\n\t" for char in said) > 0.95 * len(said) else None


# Packages


def _packages(text):
    for match in RUNNER.finditer(text):
        package = _package(match[2].split())
        if package and not VERSION.search(package):
            yield "unpinned-package", match.start(), f"{match[1]} {package} runs whatever version is published when it starts"
    for match in INSTALL.finditer(text):
        for package in match[1].split():
            if package.startswith(("-r", "-e", ".", "/", "$")):
                break
            if not package.startswith("-") and re.match(r"[A-Za-z@]", package) and not VERSION.search(package.strip("'\"")):
                yield "unpinned-package", match.start(), f"installs {package} without a version"
                break


def _package(words):
    """The package in the arguments of npx, uvx and the like."""
    named, words = None, [word.strip("'\",[]") for word in words]
    while words:
        word = words.pop(0)
        option, equals, value = word.partition("=")
        if option in ("--package", "-p", "--from"):
            return value if equals else words[0] if words else None
        if word in TAKES_VALUE and words:
            words.pop(0)
        elif word and not word.startswith("-"):
            named = word
            break
    return named if named and re.match(r"[A-Za-z@]", named) and not named.startswith(("http://", "https://")) else (
        named if named and named.startswith(("http", "git+")) else None)
