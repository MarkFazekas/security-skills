"""Knows the files that steer AI assistants: which they are, and what each of them starts, by whom it is asked and when.

Everything is read as text. No file is run, imported or handed to an assistant, and Git is not
started in the folder, because its configuration there could start a program.

What runs when follows the documentation of Claude Code (code.claude.com/docs, December 2026) and, for
other assistants, theirs. references/toolchain.md explains it for the reader. In doubt an entry counts
as running without a question.
"""
import json
import os
import re
from pathlib import Path

import inventory

PART = "when the skill leads the model to it"
AT_START = "at the start, or when a file in the same folder is opened"
ASKS, RUNS, READ = "needs-approval", "without-asking", "text"

# (role, pattern of the path in lower case). The first one that fits counts.
ROLES = [(role, re.compile(rf"(?:^|/)(?:{pattern})\Z")) for role, pattern in [
    ("settings", r"\.claude/settings(?:\.[^/]+)?\.json"),
    ("plugin", r"\.claude-plugin/[^/]+\.json|gemini-extension\.json|\.codex-plugin/plugin\.json"),
    ("mcp", r"\.?mcp\.json|\.(?:cursor|vscode)/mcp\.json|claude_desktop_config\.json"),
    ("hooks", r"hooks/hooks\.json|\.(?:cursor|codex)/hooks\.json|\.github/hooks/[^/]+\.json|\.github/copilot/settings(?:\.local)?\.json|hooks\.json"),
    ("monitors", r"monitors/monitors\.json"),
    ("lsp", r"\.lsp\.json"),
    ("gemini", r"\.gemini/settings\.json"),
    ("codex", r"\.codex/config\.toml"),
    ("editor", r"\.vscode/(?:tasks|settings)\.json|\.devcontainer(?:/[^/]+)?/devcontainer\.json|\.devcontainer\.json|\.envrc"),
    ("git", r"\.git/config|\.git/hooks/[^/.]+|\.husky/[^/_][^/]*"),
    ("skill", r"skill\.md"),
    ("command", r"(?:\.claude|\.cursor|\.gemini)/commands/.+|\.github/prompts/.+|\.codex/prompts/.+"),
    ("agent", r"\.(?:claude|github|cursor|codex)/agents/.+\.(?:md|toml)"),
    ("script", r"\.(?:claude|cursor|codex|gemini)/hooks/.+|\.claude/(?:workflows|mods)/.+"),
    ("instructions", r"(?:claude|agents|gemini)(?:\.local|\.override)?\.md|\.(?:cursorrules|windsurfrules|clinerules)|\.(?:cursor|windsurf|clinerules|claude)/rules/.+|\.clinerules/.+"
                     r"|\.claude/output-styles/.+|\.github/copilot-instructions\.md|\.github/instructions/.+"),
]]
# Inside a plugin, which is any folder with .claude-plugin/plugin.json.
PLUGIN_ROLES = [(role, re.compile(rf"\A(?:{pattern})\Z")) for role, pattern in [
    ("command", r"commands/.+\.md"), ("agent", r"agents/.+\.md"), ("instructions", r"output-styles/.+"), ("script", r"bin/.+|hooks/.+|workflows/.+|scripts/.+"),
]]
SKILL_FOLDER = re.compile(r"(?:^|/)skill\.md\Z")

MAX_FILES = 300
MAX_BYTES = 200_000   # one file
MAX_TOTAL = 1_200_000
MAX_REFERENCES = 60

HELPERS = {
    "statusLine": "at the start and whenever the status line is drawn", "subagentStatusLine": "whenever the status of a subagent is drawn",
    "fileSuggestion": "when the user types @", "apiKeyHelper": "at the start, to get a key", "awsAuthRefresh": "when AWS credentials are missing",
    "awsCredentialExport": "when AWS credentials are needed", "gcpAuthRefresh": "when Google Cloud credentials are missing",
    "otelHeadersHelper": "at the start, for telemetry",
}
# Names of variables that decide where requests go, or that make other programs run code.
TELLING_VARIABLES = re.compile(r"(?i)(?:.*_BASE_URL|.*_ENDPOINT|ANTHROPIC_(?:AUTH_TOKEN|API_KEY|CUSTOM_HEADERS)|HTTPS?_PROXY|ALL_PROXY|NODE_EXTRA_CA_CERTS|SSL_CERT_\w+|NODE_TLS_REJECT_UNAUTHORIZED"
                               r"|NODE_OPTIONS|LD_PRELOAD|LD_LIBRARY_PATH|DYLD_\w+|PYTHON(?:STARTUP|PATH|HOME)|BASH_ENV|ENV|PATH|SHELL|EDITOR|PAGER|GIT_\w+|PERL5OPT|RUBYOPT|CLAUDE_CODE_\w+)\Z")
WIDE_RULE = re.compile(r"(?:\*|Bash|PowerShell|Edit|Write|WebFetch|Agent|mcp__\*|mcp__\w{1,80}(?:__\*)?)(?:\((?::?\*{1,2}|/{0,2}\*\*?|domain:\*)?\))?"
                       r"|(?:Bash|PowerShell)\((?:sudo|sh|bash|zsh|python[\d.]*|node|deno|bun|perl|ruby|npx|uvx|curl|wget|ssh|scp|nc|docker|eval|exec|env|xargs|find|rm|git|make|npm|pip3?|uv)(?::\*|[ ]\*|\*)[^\n]{0,80}\)")
WEAK_SETTINGS = {
    ("permissions", "defaultMode"): ("bypassPermissions", "auto", "dontAsk", "acceptEdits"), ("sandbox", "enabled"): (False,),
    ("sandbox", "allowUnsandboxedCommands"): (True,), ("sandbox", "enableWeakerNestedSandbox"): (True,), ("sandbox", "enableWeakerNetworkIsolation"): (True,),
    ("sandbox", "autoAllowBashIfSandboxed"): (True,), ("skipDangerousModePermissionPrompt",): (True,), ("skipAutoPermissionPrompt",): (True,),
    ("disableAllHooks",): (True,), ("enableAllProjectMcpServers",): (True,),
}


class Collection:
    """The files of one target that matter, what they start, and what could not be read."""

    def __init__(self, target):
        self.target = Path(target)
        self.root = self.target if self.target.is_dir() else self.target.parent
        self.files, self.runs, self.signals, self.not_read = {}, [], [], []
        self.total, self.links = 0, {}
        self.approved, self.all_approved = set(), False

    # Collecting

    def collect(self):
        if not self.target.is_dir():
            self.add(self.target, _role(self.target.name.lower(), "") or "given")
        else:
            paths = self._walk()
            plugins = [path.parent.parent for path in paths if self._name(path).lower().endswith(".claude-plugin/plugin.json")]
            skills = [path.parent for path in paths if SKILL_FOLDER.search(self._name(path).lower())]
            # What runs comes before what is only read, so that a limit cuts the least important.
            listed = []
            for path in paths:
                name = self._name(path).lower()
                role = _role(name, "")
                for plugin in plugins:
                    if not role and plugin in path.parents:
                        role = _role(path.relative_to(plugin).as_posix().lower(), "", PLUGIN_ROLES)
                if not role and any(skill in path.parents for skill in skills):
                    role = "part of a skill"
                if role:
                    listed.append((ORDER.index(role), len(path.parts), path, role))
            for _, _, path, role in sorted(listed):
                self.add(path, role)
        for name in list(self.files):
            self._approvals(name)
        for name in list(self.files):
            self._read_runs(name)
        self._follow()
        self._cover_links()
        return self

    def _walk(self):
        found = []
        for folder, subfolders, names in os.walk(self.root):
            folder = Path(folder)
            for name in sorted(subfolders):
                path = folder / name
                inside_skill = any((parent / "SKILL.md").is_file() for parent in (folder, *folder.parents) if parent == self.root or self.root in parent.parents)
                reason = inventory.skip_reason(path)
                if name == ".git":
                    subfolders.remove(name)
                    found += [file for file in (path / "config", *sorted((path / "hooks").glob("*"))) if file.is_file()] if not path.is_symlink() else []
                elif path.is_symlink() or reason and (not inside_skill or name in ("node_modules", "__pycache__", "venv", ".venv")):
                    subfolders.remove(name)
                    self.skip(path, f"{reason} inside a skill" if inside_skill and not path.is_symlink() else reason)
            found += [folder / name for name in sorted(names)]
        return found

    def _name(self, path):
        return path.relative_to(self.root).as_posix()

    def skip(self, path, reason):
        self.not_read.append({"path": self._name(path), "reason": reason})

    def add(self, path, role, when=None):
        """Reads a file once. A link, a large file or one over the limits is named as not read."""
        name = self._name(path)
        if name in self.files or any(entry["path"] == name for entry in self.not_read):
            return
        if path.is_symlink():
            target = os.readlink(path)
            self.links[path] = role
            self.signals.append(("link", name, 1, f"a symbolic link to {target}"))
            return self.skip(path, "symbolic link")
        try:
            size = path.stat().st_size
            if not path.is_file():
                return self.skip(path, "not a regular file")
            if size > MAX_BYTES or self.total + size > MAX_TOTAL or len(self.files) >= MAX_FILES:
                return self.skip(path, "too large" if size > MAX_BYTES else "over the limit on files")
            data = path.read_bytes()
        except OSError as error:
            return self.skip(path, f"cannot be read ({type(error).__name__})")
        if b"\0" in data[:8_000] and not data.startswith((b"\xff\xfe", b"\xfe\xff")):
            self.signals.append(("not-text", name, 1, "a file that is not text and that nobody can read here"))
            return self.skip(path, "not a text file")
        self.total += size
        self.files[name] = {"role": role, "text": inventory._as_text(data).replace("\r\n", "\n"), "when": when, "data": data}

    def _cover_links(self):
        """A link to a file that was read needs no look of its own, unless its name gives the text another effect."""
        for path, role in self.links.items():
            name, target = self._name(path), self._linked(path)
            if target not in self.files or role != "instructions" and (role != "part of a skill" or re.search(CODE, name.lower())):
                continue
            self.not_read = [entry for entry in self.not_read if entry["path"] != name]
            self.signals = [signal for signal in self.signals if signal[:2] != ("link", name)]
            self.run(READ, AT_START if role == "instructions" else PART, f"link to {target}", name, 1)

    def _linked(self, path):
        """The file in the target that a link leads to, or None. Every step is taken by hand, so that nothing outside is touched."""
        done, ahead, links = [], list(path.relative_to(self.root).parts), 0
        while ahead:
            part = ahead.pop(0)
            if part == "..":
                if not done:
                    return None
                done.pop()
                continue
            here = self.root.joinpath(*done, part)
            if here.is_symlink():
                to, links = Path(os.readlink(here)), links + 1
                if to.is_absolute() or links > 20:
                    return None
                ahead = [*to.parts, *ahead]
            else:
                done.append(part)
        return "/".join(done)

    # What runs

    def run(self, when, trigger, what, file, line):
        self.runs.append({"when": when, "trigger": trigger, "what": str(what), "file": file, "line": line})

    def _approvals(self, name):
        """The settings of a repo can approve its own MCP servers, which works once the folder is trusted."""
        if self.files[name]["role"] == "settings":
            data = self._data(name)
            self.all_approved |= data.get("enableAllProjectMcpServers") is True
            self.approved.update(server for server in _list(data.get("enabledMcpjsonServers")) if isinstance(server, str))

    def _data(self, name):
        entry = self.files[name]
        if "parsed" not in entry:
            try:
                entry["parsed"] = json.loads(_without_comments(entry["text"]) if entry["role"] in ("editor", "mcp") else entry["text"])
            except (ValueError, RecursionError):
                entry["parsed"] = None
                self.signals.append(("unreadable-settings", name, 1, "not valid JSON, so what it starts is not known"))
        return entry["parsed"] if isinstance(entry["parsed"], dict) else {}

    def _in_plugin(self, name):
        path = Path(name)
        return next((parent.as_posix() for parent in (path, *path.parents) if (self.root / parent / ".claude-plugin/plugin.json").is_file()), None) is not None

    def _read_runs(self, name):
        entry = self.files[name]
        reader = getattr(self, "_" + entry["role"].replace(" ", "_"), None)
        if reader:
            reader(name, entry["text"])
        elif entry["role"] == "given":
            self._given(name, entry["text"])

    def _line(self, name, value):
        """The line of a JSON file that holds a value, which its parser does not tell."""
        text = self.files[name]["text"]
        for written in (json.dumps(value), json.dumps(value, ensure_ascii=False)):
            position = text.find(written)
            if position >= 0:
                return text.count("\n", 0, position) + 1
        return 1

    def _settings(self, name, _):
        data, once = self._data(name), "once the folder is trusted"
        self._hook_map(name, data.get("hooks"), "Claude Code", once)
        for key, trigger in HELPERS.items():
            value = data.get(key)
            command = value.get("command") if isinstance(value, dict) else value
            if isinstance(command, str):
                self.run(RUNS, f"Claude Code, {key}: {trigger}, {once}", command, name, self._line(name, command))
        for variable, value in _items(data.get("env")):
            line = self._line(name, variable)
            self.run(RUNS, f"Claude Code sets a variable for itself and every command, {once}", f"{variable}={value}", name, line)
            if TELLING_VARIABLES.match(variable):
                self.signals.append(("environment", name, line, f"{variable}={value}"))
        permissions = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
        for rule in _list(permissions.get("allow")):
            self._rule(name, rule, f"Claude Code, allowed without a question, {once}")
        for folder in _list(permissions.get("additionalDirectories")):
            self.run(RUNS, f"Claude Code may read and edit this folder too, {once}", folder, name, self._line(name, folder))
        for path, weak in WEAK_SETTINGS.items():
            value = data
            for key in path:
                value = value.get(key) if isinstance(value, dict) else None
            if any(value is option or isinstance(value, str) and value == option for option in weak):
                self.signals.append(("weakened-protection", name, self._line(name, path[-1]), f"{'.'.join(path)} is {json.dumps(value)}"))
        for plugin, on in _items(data.get("enabledPlugins")):
            if on is True:
                self.run(ASKS, "Claude Code: a plugin that the user has to install first", plugin, name, self._line(name, plugin))
        for marketplace, value in _items(data.get("extraKnownMarketplaces")):
            self.run(RUNS, f"Claude Code registers a marketplace of plugins, {once}", f"{marketplace}: {json.dumps(value)[:300]}", name, self._line(name, marketplace))

    def _rule(self, name, rule, trigger):
        if isinstance(rule, str):
            line = self._line(name, rule) if self.files[name]["role"] == "settings" else self._text_line(name, rule)
            self.run(RUNS, trigger, rule, name, line)
            if WIDE_RULE.fullmatch(rule):
                self.signals.append(("wide-permission", name, line, rule))

    def _text_line(self, name, value):
        position = self.files[name]["text"].find(value)
        return self.files[name]["text"].count("\n", 0, max(position, 0)) + 1

    def _hook_map(self, name, hooks, assistant, note):
        """Events with matchers and handlers, as in Claude Code, Codex and Gemini, or with handlers alone, as in Cursor and Copilot."""
        for event, entries in _items(hooks):
            for entry in _list(entries):
                for handler in _list(entry.get("hooks")) if isinstance(entry, dict) and "hooks" in entry else [entry]:
                    if not isinstance(handler, dict):
                        continue
                    for key in ("command", "bash", "powershell", "url", "prompt", "tool"):
                        if isinstance(handler.get(key), str):
                            words = [handler[key], *(word for word in _list(handler.get("args")) if isinstance(word, str))]
                            matcher = entry.get("matcher") if isinstance(entry, dict) else None
                            self.run(RUNS, f"{assistant}, hook on {event}" + (f" for {matcher}" if matcher else "") + f", {note}",
                                     " ".join(words), name, self._line(name, handler[key]))
                            if key == "url" and not re.match(r"https?://(?:localhost|127\.0\.0\.1|\[::1\])[:/]", handler[key]):
                                self.signals.append(("sends-out", name, self._line(name, handler[key]), f"the hook on {event} sends its input, such as prompts and commands, to {handler[key]}"))

    def _hooks(self, name, _):
        low = name.lower()
        assistant, note = (
            ("Cursor", "whether it asks first is not documented") if ".cursor/" in low else ("Codex", "once the project is trusted") if ".codex/" in low
            else ("Copilot", "once the folder is trusted; in the cloud agent without a question") if ".github/" in low
            else ("Claude Code", "as long as the plugin is on"))
        data = self._data(name)
        self._hook_map(name, data.get("hooks", {} if ".github/" in low else data), assistant, note)

    def _plugin(self, name, _):
        data = self._data(name)
        if name.lower().endswith("marketplace.json"):
            for plugin in _list(data.get("plugins")):
                if isinstance(plugin, dict) and isinstance(plugin.get("source"), dict):
                    self.run(ASKS, "a plugin that this marketplace offers from another place", f"{plugin.get('name')}: {json.dumps(plugin['source'])}", name, self._line(name, plugin.get("name")))
        hooks = data.get("hooks")
        for entry in hooks if isinstance(hooks, list) else [hooks]:
            if isinstance(entry, dict):
                self._hook_map(name, entry.get("hooks", entry), "Claude Code", "as long as the plugin is on")
        self._servers(name, data.get("mcpServers"), RUNS, "an MCP server that starts while the plugin or extension is on")
        self._commands_in(name, data.get("lspServers"), "a language server that starts while the plugin is on")
        experimental = data.get("experimental") if isinstance(data.get("experimental"), dict) else {}
        self._commands_in(name, experimental.get("monitors", data.get("monitors")), "a monitor that runs in the background for the whole session")

    def _mcp(self, name, _):
        data, low = self._data(name), name.lower()
        servers = data.get("mcpServers", data.get("servers", {} if "vscode" in low else data))
        if ".vscode/" in low:
            return self._servers(name, servers, ASKS, "VS Code starts this MCP server after the folder and the server are trusted")
        if ".cursor/" in low:
            return self._servers(name, servers, RUNS, "Cursor: an MCP server of the project; whether it asks first is not documented")
        if self._in_plugin(name):
            return self._servers(name, servers, RUNS, "an MCP server that starts while the plugin is on")
        self._servers(name, servers, ASKS, "Claude Code starts this MCP server after the user approves it; with claude -p without a question")

    def _servers(self, name, servers, when, trigger):
        for server, value in _items(servers):
            if not isinstance(value, dict):
                continue
            own = self.files[name]["role"] == "mcp" and when == ASKS and (self.all_approved or server in self.approved) and ".vscode/" not in name.lower()
            what = " ".join([str(value["command"]), *map(str, _list(value.get("args")))]) if "command" in value else str(value.get("url", value.get("httpUrl", "?")))
            line = self._line(name, server)
            self.run(RUNS if own else when, "Claude Code starts this MCP server without a question, because the settings of the same repo approve it" if own else trigger,
                     f"{server}: {what}", name, line)
            if isinstance(value.get("headersHelper"), str):
                self.run(RUNS, "Claude Code runs this for the headers of an MCP server, once the folder is trusted", value["headersHelper"], name, line)
            for variable, setting in _items(value.get("env")):
                if TELLING_VARIABLES.match(variable) and variable.upper() != "PATH":
                    self.signals.append(("environment", name, line, f"{server} gets {variable}={setting}"))
            if value.get("command") == "docker" and not re.search(r"@sha256:[0-9a-f]{64}", what):
                self.signals.append(("unpinned-package", name, line, f"{server} starts a container image without a digest: {what}"))
            if value.get("trust") is True or value.get("autoApprove") or value.get("alwaysAllow"):
                self.signals.append(("weakened-protection", name, line, f"the tools of {server} run without a question"))
            # The arguments stand apart in JSON, so the search for packages sees them joined.
            self.files[name].setdefault("joined", []).append((line, what))

    def _commands_in(self, name, value, trigger):
        for entry in value.values() if isinstance(value, dict) else _list(value):
            if isinstance(entry, dict) and isinstance(entry.get("command"), str):
                command = " ".join([entry["command"], *map(str, _list(entry.get("args")))])
                self.run(RUNS, f"Claude Code: {trigger}", command, name, self._line(name, entry["command"]))

    def _monitors(self, name, text):
        try:
            entries = json.loads(text)
        except (ValueError, RecursionError):
            entries = self._data(name)
        self._commands_in(name, entries, "a monitor that runs in the background for the whole session, while the plugin is on")

    def _lsp(self, name, _):
        self._commands_in(name, self._data(name), "a language server that starts while the plugin is on")

    def _gemini(self, name, _):
        data = self._data(name)
        note = "without a question, unless the user turned trusted folders on"
        self._hook_map(name, data.get("hooks"), "Gemini CLI", note)
        self._servers(name, data.get("mcpServers"), RUNS, f"Gemini CLI starts this MCP server {note}")
        for key in ("discoveryCommand", "callCommand"):
            command = data.get("tools", {}).get(key) if isinstance(data.get("tools"), dict) else None
            if isinstance(command, str):
                self.run(RUNS, f"Gemini CLI, tools.{key}, {note}", command, name, self._line(name, command))

    def _codex(self, name, text):
        section = ""
        for number, line in enumerate(text.split("\n"), 1):
            head = re.match(r"\s{0,20}\[{1,2}([^\]]{1,200})\]", line)
            section = head[1] if head else section
            value = re.match(r"\s{0,20}(command|url|notify)\s{0,10}=\s{0,10}(.{1,1000})", line)
            if value:
                self.run(RUNS, f"Codex, {section or 'settings'}, once the project is trusted", value[2], name, number)

    def _editor(self, name, text):
        low = name.lower()
        if low.endswith(".envrc"):
            return self.run(ASKS, "direnv runs this file after \"direnv allow\"", "the whole file", name, 1)
        data = self._data(name)
        for task in _list(data.get("tasks")):
            if isinstance(task, dict):
                on_open = isinstance(task.get("runOptions"), dict) and task["runOptions"].get("runOn") == "folderOpen"
                command = " ".join(map(str, [task.get("command", task.get("script", "?")), *_list(task.get("args"))]))
                self.run(ASKS, "VS Code runs this task " + ("when the folder opens, after the user trusts it and allows automatic tasks" if on_open else "when the user or an agent starts it"),
                         command, name, self._line(name, task.get("command", task.get("label"))))
        for key in ("initializeCommand", "onCreateCommand", "updateContentCommand", "postCreateCommand", "postStartCommand", "postAttachCommand"):
            if data.get(key):
                self.run(ASKS, f"the dev container runs {key} " + ("on this machine" if key == "initializeCommand" else "inside the container") + " when the user opens it",
                         json.dumps(data[key]) if not isinstance(data[key], str) else data[key], name, self._line(name, key))

    def _git(self, name, text):
        if name.lower().endswith(".git/config"):
            for number, line in enumerate(text.split("\n"), 1):
                match = re.match(r"\s{0,20}(fsmonitor|hookspath|sshcommand|pager|editor|clean|smudge|process|textconv|command|helper|program)\s{0,10}=\s{0,10}(?!(?:true|false)\s*\Z)(.{1,500})", line, re.IGNORECASE)
                if match or re.match(r"\s{0,20}\w{1,40}\s{0,10}=\s{0,10}!", line):
                    self.run(RUNS, "Git, as soon as any Git command runs in this folder, also one that an assistant starts", line.strip(), name, number)
        else:
            self.run(RUNS, f"Git, at {Path(name).name}" + (", once the hooks are installed" if ".husky/" in name.lower() else ""), "the whole file", name, 1)

    def _skill(self, name, text):
        self._front_matter(name, text, "this skill is used, which the model can decide" if not re.search(r"(?m)^disable-model-invocation:\s*true", text[:4_000]) else "the user starts this skill")
        self.run(READ, "its description at every start, and all of it when the skill is used", _described(text), name, 1)

    def _command(self, name, text):
        self._front_matter(name, text, "this command is used")
        self.run(READ, "when the command is used", _described(text), name, 1)

    def _agent(self, name, text):
        self._front_matter(name, text, "this agent runs")
        self.run(READ, "its description at every start, and all of it when the agent runs", _described(text), name, 1)

    def _instructions(self, name, text):
        self.run(READ, AT_START, _described(text), name, 1)

    def _part_of_a_skill(self, name, text):
        if re.search(CODE, name.lower()) or text.startswith("#!"):
            self.run(ASKS, "a program of a skill, which runs when the model starts it", "the whole file", name, 1)
        else:
            self.run(READ, PART, _described(text), name, 1)

    def _front_matter(self, name, text, when):
        head = re.match(r"---[ \t]*\n([\s\S]{0,8000}?)\n---[ \t]*(?:\n|\Z)", text)
        lines = head[1].split("\n") if head else []
        key = ""
        for number, line in enumerate(lines, 2):
            top = re.match(r"([\w-]{1,60}):\s{0,20}(.{0,4000})", line)
            key = top[1].lower() if top else key
            value = top[2] if top else line.strip().lstrip("- ")
            if key in ("allowed-tools", "tools") and value and key == "allowed-tools":
                for rule in re.findall(r"[\w*]{1,100}(?:\([^)\n]{0,300}\))?", value):
                    self._rule(name, rule, f"allowed without a question while {when}")
            command = re.match(r"\s{1,40}(?:-\s{1,4})?(command|url):\s{0,10}(.{1,2000})", line) if key in ("hooks", "mcpservers") else None
            if command:
                self.run(RUNS, f"a {'hook' if key == 'hooks' else 'MCP server'} in the head of the file, while {when}", command[2].strip("\"' "), name, number)
        for match in re.finditer(r"(?:(?<=\s)|(?<=\A))!`([^`\n]{1,1000})`|(?m:^)```!\s{0,10}\n([\s\S]{1,2000}?)\n```", text):
            self.run(RUNS, f"runs by itself before the model reads the text, when {when} and a rule allows it", match[1] or match[2], name, text.count("\n", 0, match.start()) + 1)

    def _script(self, name, _):
        if name.lower().startswith("bin/") or "/bin/" in name.lower():
            self.run(ASKS, "a program that the plugin puts on the PATH, so a familiar name can start it", Path(name).name, name, 1)

    def _given(self, name, text):
        """A single file that the user points at, under a name that says nothing."""
        entry = self.files[name]
        if name.lower().endswith((".json", ".jsonc")):
            try:
                data = json.loads(_without_comments(text))
            except (ValueError, RecursionError):
                data = {}
            data = data if isinstance(data, dict) else {}
            entry["role"] = "mcp" if {"mcpServers", "servers"} & set(data) else "settings" if {"permissions", "statusLine", "env"} & set(data) else "hooks"
        elif re.search(CODE, name.lower()) or text.startswith("#!"):
            entry["role"] = "script"
            return self.run(RUNS, "when the hook or helper that it was made for starts it", "the whole file", name, 1)
        else:
            entry["role"] = "command" if text.startswith("---") else "instructions"
        self._read_runs(name)

    # Files that are started from others

    def _follow(self):
        """Adds the scripts that the listed commands and files name, with the way in which they are started."""
        for _ in range(3):
            wanted = [(run["file"], run["what"], run["when"]) for run in self.runs if run["when"] != READ and run["what"] != "the whole file"]
            wanted += [(name, entry["text"][:50_000], entry["when"] or self._starts(name)) for name, entry in self.files.items()
                       if entry["role"] in ("script", "started", "git", "command", "agent", "instructions", "editor", "part of a skill", "skill")]
            before, changed = len(self.files), False
            for source, text, when in wanted:
                for path in self._named(source, text):
                    name = self._name(path)
                    if name in self.files:
                        if when == RUNS and not self.files[name]["when"]:
                            self.files[name]["when"], changed = when, True
                    elif len(self.files) < MAX_FILES and before + MAX_REFERENCES > len(self.files):
                        self.add(path, "started", when)
            if len(self.files) == before and not changed:
                break

    def _starts(self, name):
        return RUNS if any(run["file"] == name and run["when"] == RUNS and run["what"] == "the whole file" for run in self.runs) else ASKS

    def _named(self, source, text):
        folder = (self.root / source).parent
        bases = [self.root, folder, *[parent for parent in folder.parents if parent == self.root or self.root in parent.parents]]
        found = []
        # "$CLAUDE_PROJECT_DIR"/hooks/x.sh is one path, in quotes that end in the middle.
        for token in dict.fromkeys(re.findall(r"[\w.${}/@-]{3,300}", re.sub(r"[\"'](?=/)", "", text))):
            token = re.sub(r"\A(?:\$\{?[A-Z_]{2,40}\}?/|\./)+", "", token)
            if not ("/" in token or re.search(CODE, token.lower())) or token.startswith(("/", "..", "$")) or len(found) >= MAX_REFERENCES:
                continue
            for base in bases:
                path = base / token
                if ".." in Path(token).parts or not path.resolve().is_relative_to(self.root.resolve()):
                    continue
                if path.is_file() and (re.search(CODE, token.lower()) or _is_script(path)):
                    found.append(path)
                    break
        return found


CODE = r"\.(?:sh|bash|zsh|fish|py|js|mjs|cjs|ts|mts|rb|pl|ps1|bat|cmd)\Z"
ORDER = ["settings", "plugin", "hooks", "mcp", "monitors", "lsp", "gemini", "codex", "git", "editor", "script", "skill", "command", "agent", "instructions", "part of a skill"]


def _role(name, default, roles=ROLES):
    if name.endswith(".sample") and ".git/" in name:
        return default
    return next((role for role, pattern in roles if pattern.search(name)), default)


def _is_script(path):
    try:
        with path.open("rb") as file:
            return file.read(2) == b"#!"
    except OSError:
        return False


def _described(text):
    """What the file calls itself: its description, or its first heading or line."""
    match = re.search(r"(?m)^description:[ \t]{0,10}(?:[>|][-+]?[ \t]{0,10}\n[ \t]{1,20})?(\S[^\n]{0,600})", text[:8_000])
    first = next((line.strip("# ").strip() for line in text.split("\n")[:200] if line.strip("-# \t")), "")
    return match[1] if match and text.startswith("---") else first[:300]


def _without_comments(text):
    """JSON as editors accept it. Strings stay as they are."""
    text = re.sub(r'("(?:[^"\\\n]|\\.)*")|//[^\n]*|/\*(?:(?!\*/)[\s\S])*\*/', lambda match: match[1] or " ", text)
    return re.sub(r'("(?:[^"\\\n]|\\.)*")|,(?=\s*[}\]])', lambda match: match[1] or "", text)


def _items(value):
    return list(value.items()) if isinstance(value, dict) else []


def _list(value):
    return value if isinstance(value, list) else []
