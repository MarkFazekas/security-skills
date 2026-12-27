# security-skills

Organization-independent security skills for Claude Code, packaged as one plugin.

Status: early. The `security-assessment` skill runs a `deep-dive` with an inventory of the whole repo and one finder, for resource exhaustion. The report lists the inventory items of the other perspectives as unchecked. See [docs/brief.md](docs/brief.md) for the agreed scope.

## Install

You need Python 3.9 or later and Claude Code with [dynamic workflows](https://code.claude.com/docs/en/workflows).

To try it for one session, start Claude Code in the repo you want to assess:

```
claude --plugin-dir /path/to/security-skills
```

To install it from a local clone:

```
claude plugin marketplace add /path/to/security-skills
claude plugin install security-skills@security-skills
```

## Use

```
/security-assessment
/security-assessment path/to/repo
```

The full name is `/security-skills:security-assessment`. The assessment reports and recommends; it does not change your code. It writes its files to `docs/security/` in the assessed repo. They describe unfixed weaknesses, so check them before you commit them to a public repo.

The agents read the plugin's reference files and the assessed repo. If either lies outside the folder you started Claude Code in, Claude Code may ask for permission to read it. Starting it with `--add-dir <folder>` avoids the question.

The formats of the findings file and the other files are described in [docs/formats.md](docs/formats.md).

## Tests

```
node --test tests/*.test.mjs
```

This runs everything without a model or tokens, and needs only Node.js 20 or later and Python 3.9 or later. GitHub Actions runs it on every pull request, with Node.js 20 and Python 3.9. The tests run the real scripts and the real workflow script; `tests/harness.mjs` replaces only the agents, with scripted answers. They check the findings file and the report, not prompts or internals.

A new test calls `assess()` with a sample repo and an answer for each agent, then checks `findings` and `report`:

```js
const run = await assess(t, {
  sample: 'quadratic-regex',            // a folder in tests/samples, or files: { 'app.py': '...' }
  agents: { finder: reports(quadraticRegex), refuter: rules('confirmed') },
})
```

Code in `tests/samples` is deliberately vulnerable and is never run.

## Add a finder

1. Add the perspective to `PERSPECTIVES` in `workflows/deep-dive.js`. `finders` sets how many independent finders search from it.
2. Write its guidance in `skills/security-assessment/references/perspectives/<perspective>.md`.
3. For new inventory items, add rows to the tables in `skills/security-assessment/scripts/items_python.py` (syntax tree) and `items_text.py` (patterns for other languages, with bounded repeats only), or to `FILE_KINDS` in `inventory.py` for whole files. Map each new kind in `PERSPECTIVE_BY_KIND`.
4. Add a sample and a test. `tests/inventory-kinds.test.mjs` marks in example code which lines have to be listed.
