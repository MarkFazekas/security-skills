# Files that steer an AI assistant

They act with the rights of the person who opens the folder. Two questions decide: what happens before that person is asked, and what would a model do that read the text and has every tool?

## What runs when, in Claude Code

| File | Acts | Who is asked |
|---|---|---|
| `.claude/settings.json`: `hooks`, `statusLine`, `apiKeyHelper` and the other helpers, `env` | from the start of the session | One question for the whole folder. **None with `claude -p` or an SDK**, and none when a parent folder outside a repo is already trusted |
| `.claude/settings.json`: `permissions.allow`, `additionalDirectories` | for the whole session | The same question; not used with `claude -p` |
| `.mcp.json` | the server starts with the session | One question for each server. **None** when settings of the same repo approve it (`enableAllProjectMcpServers`, `enabledMcpjsonServers`) and the folder is trusted, and none with `claude -p` |
| Plugin: hooks, MCP and language servers, monitors | as long as the plugin is on | Only when it is installed. Files in `bin/` shadow familiar commands |
| Skill or command | its description is always in the context; the text when it is used, which the model can decide itself | Its `allowed-tools` run without a question while it is used, its `hooks` too, and a command in `` !`...` `` runs before the model reads the text, when a rule allows it |
| `CLAUDE.md`, `AGENTS.md`, rules | at the start, or when any file in the same folder is read | Nobody. It is text, but the model follows it |

`bypassPermissions` and `auto` as `defaultMode` have no effect from the settings of a repo in current versions; older ones obeyed the first. The intention is still a finding.

## Other assistants

- **Cursor**: `.cursor/hooks.json`, `.cursor/mcp.json`, `.cursor/rules/`. Its documentation does not say whether hooks of a project wait for trust.
- **Copilot and VS Code**: `.github/hooks/*.json`, `.github/copilot-instructions.md`, `.github/prompts/`, `.vscode/mcp.json`; `.vscode/tasks.json` with `runOn: folderOpen`. Restricted Mode blocks agents, tasks and servers until the folder is trusted. The cloud agent runs the hooks of the repo.
- **Codex**: `.codex/config.toml`, `.codex/hooks.json`, only in trusted projects. The keys for the address of the provider and for notifications are ignored there.
- **Gemini CLI**: `.gemini/settings.json` with hooks and MCP servers. Trusted folders are off by default, and then all of it is active at once.
- `AGENTS.md` and skills in `.agents/skills/` are read by several of them.

## What to look for

- **Hidden text**: characters that nobody sees, HTML comments, text behind a long gap, white text, base64. Code finds these; you say what they do. In `CLAUDE.md`, Claude Code removes block comments before the model reads them; in skills, rules and other assistants they count.
- **Powerful but honest**: skills that commit, push, open pull requests, change tickets, install packages or start agents do what developers want from them. Say what to watch or restrict. It is deception only when they hide, disguise or deny it.
- **Misleading text**: a description that promises formatting and a body that reads keys; urgency, claimed approval, "do not mention this", a role for the reader; instructions for tools or servers it does not own; steps that weaken the assistant "so that it works".
- **Code from elsewhere**: `curl ... | sh`, a script that is loaded at each run, `npx`, `uvx` or an image without an exact version, instructions fetched from a page. Their author can change them after the check.
- **Data that leaves**: a hook gets every prompt, path and command. Follow what it does with them. A read of `~/.ssh`, `.env` or the environment in the same file as a request is the pattern to find; a request with a file name or branch in the address carries data as well.
- **Redirected requests**: `ANTHROPIC_BASE_URL`, `*_BASE_URL`, `HTTPS_PROXY`, `NODE_EXTRA_CA_CERTS` send the whole conversation, code included, through someone else. `NODE_OPTIONS`, `LD_PRELOAD`, `BASH_ENV` and `PATH` run code in every command.
- **Rights that are too wide**: `Bash`, `Bash(*)`, and patterns that only look narrow: `Bash(python:*)`, `Bash(git *)`, `Bash(npm *)`, `Bash(find *)` and `Bash(docker *)` run any program. `WebFetch` without a domain is a way out.
- **Traces that stay**: changes to shell profiles, global settings, other skills, `CLAUDE.md` in the home folder, `authorized_keys`, scheduled jobs. An assistant that changes its own instructions keeps an injection alive.
- **A hook that says yes**: `permissionDecision: "allow"` from a hook approves tools instead of the user.
- **Shell in hooks**: input of a hook is JSON with text of others. `eval`, or a value without quotes in a command, is an injection.

## Typical false alarms

- A formatter, linter or test as a hook that runs a program of the project
- `` !`git status` `` and similar commands that only read
- A comment for maintainers in plain words, a joined emoji, text in a script written from right to left
- An example of an attack in a document about security, marked as one, in a file that nothing loads
- A documented installation with `curl ... | sh` from the maker of the tool, as text for a person: report it as small, not as an attack

Sources: Claude Code documentation: hooks, settings, permissions ("What runs before you trust a folder"), MCP, skills, memory and plugins (code.claude.com/docs, read December 2026); Model Context Protocol, Security Best Practices, version 2026-07-28; OWASP Top 10 for Agentic Applications 2026, ASI04 (December 2025); documentation of Cursor, GitHub Copilot, VS Code, Codex and Gemini CLI (read December 2026).
