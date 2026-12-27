# security-skills

Organization-independent security skills for Claude Code, packaged as one plugin.

Status: early. The `security-assessment` skill has four modes. A `review`, the default, looks at one pull request, branch, change, file, endpoint or feature and [answers in the conversation](#review-a-change). `toolchain` tells whether a repo, skill, plugin, hook or MCP configuration can be trusted [before you use it](#before-you-trust-something). A `deep-dive` looks at a whole application: it asks for your approval, lists the security-relevant code of the whole repo, maps the application, searches it from seven perspectives, tries to refute every finding, searches again what was left unchecked, rechecks the open findings of earlier assessments, rates the severity of the rest and groups those that one change fixes. `asvs` gives [a verdict on every requirement](#check-against-the-owasp-asvs) of the OWASP ASVS 5.0 at a level. The AI perspective is the deepest: prompt injection, retrieval and memory, agent tools, MCP servers, and limits on model use, each with a reference of its own. A defence that exists only in a prompt never counts. Reviews and finders get guidance for Python, FastAPI, Django, Flask, TypeScript, Node.js, Next.js, React, GitHub Actions, dependencies, Docker, operations and privacy, and only what fits the code. What a repo cannot show, such as the rules of a branch, is marked for a manual check, with the command or place to look it up. Privacy findings are no legal advice. See [docs/brief.md](docs/brief.md) for the agreed scope.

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

The full name is `/security-skills:security-assessment`. It reports and recommends; it does not change your code.

### Review a change

```
/security-assessment
/security-assessment PR 123
/security-assessment POST /orders in the API
```

Without a target it takes the work in progress on your branch, or else the last commit, and says so. It looks at the changed code, what that calls and what calls it, tries to refute its own findings, and answers in the conversation with file and line, the fix, and what it did not check. It uses no other agents, runs none of your code and writes no file unless you ask. For a pull request on GitHub, Git fetches the commits when they are missing, without a checkout; `gh` helps when it is installed. See [the format](docs/formats.md#review-scope-version-1).

### Assess a whole application

```
/security-assessment deep-dive
/security-assessment deep-dive path/to/repo
```

Before it starts, it shows the number of agents, the scanners that could help and where the report goes, and asks once. Nothing starts without that approval; a request that accepts the cost in words, such as "up to 40 agents are fine", counts as one.

It writes its files to `docs/security/` in the assessed repo. When the repo is public, or when it cannot tell, it asks first and offers a folder outside, by default under `~/security-assessments`. `findings.json` holds every finding complete; `report.md` is a short overview that leads to the fixes. They describe unfixed weaknesses, so check them before you share them. Secret values and local paths are removed from them by code, on a best effort basis.

Each run writes a folder of its own, so keep the folders, and use the same place again: the next assessment reads them, keeps the IDs of findings it recognises, and rechecks every open one. A finding is called fixed only with the code that shows it, and fix deadlines count from the day it was first seen. The agents that search never learn about earlier findings.

A repo can change the neutral defaults in `.security/profile.json`: fix deadlines, sensitive data types, ASVS level, paths to leave out, and documents that record accepted risks. Every field is optional:

```json
{
  "version": 1,
  "fix_deadline_days": { "critical": 3 },
  "excluded_paths": ["legacy"],
  "decisions": ["docs/decisions.md"]
}
```

The report lists everything the profile caused. Findings covered by a decision keep their severity and move to their own section, with the decision quoted. See [the format](docs/formats.md#organization-profile-version-1).

### Check against the OWASP ASVS

```
/security-assessment asvs level 2
```

Every requirement of the [OWASP Application Security Verification Standard](https://github.com/OWASP/ASVS) 5.0.0 up to the level gets a verdict: pass, fail, partial, manual or not applicable. The level comes from your request, else from the profile, else it is 2. A pass needs code that shows it, a failure has a finding, and what nobody could settle stays open as manual. A second agent tries to defeat a sample of the passes. It writes the same files as a deep-dive, and the matrix also as `asvs-matrix.csv`.

| Level | Requirements | Agents, at most |
|---|---|---|
| 1 | 70 | 15 |
| 2 | 253 | 28 |
| 3 | 345 | 32 |

Open findings of earlier assessments are rechecked, by up to 4 more agents. It looks for what the standard asks, so it does not replace a deep-dive, and it is evidence for a compliance check, not a certificate. See [the rules](docs/formats.md#asvs-matrix-version-1).

### Before you trust something

```
/security-assessment Can I trust ~/downloads/some-skill?
```

Start Claude Code in **another folder** and pass the path. When you open Claude Code inside an unknown repo and trust the folder, its hooks, settings and MCP servers can already act; `claude -p` there does not even ask.

The target can be a repo, a single skill, a plugin, a hook script or an MCP configuration, also of Cursor, Copilot, VS Code, Codex or Gemini CLI where their files are documented. Nothing in it is run, and no assistant opens its files: a script makes neutral copies, and two to four agents read those. You get a verdict with the at most five points that matter most: "do not trust it" is for what deceives or harms, "usable with care" for honest tools that can do a lot, and "check these points" when something stayed open. Apart from each other you see what runs without a question, what needs approval, and what is only text for the model. Invisible characters, encoded text, unpinned packages and wide permissions are found by code. Files are written only when you ask for them.

It does not look at the other code of the repo, and "nothing found" is no proof. The verdict holds for the content that was checked, not for the next version. See [the rules](docs/formats.md#toolchain-check-version-2).

### External scanners

The assessment works without any scanner, and the report says which ones were missing. It installs nothing. With your agreement it runs those that are installed and suit the repo:

| Scanner | Finds | Network |
|---|---|---|
| [Semgrep](https://semgrep.dev/docs/getting-started/quickstart) | Dangerous code patterns | Downloads rules; sends no code |
| [Gitleaks](https://github.com/gitleaks/gitleaks#installing) | Secrets | None |
| [Trivy](https://trivy.dev/docs/latest/getting-started/installation/) | Vulnerable dependencies | Downloads its database |
| [OSV-Scanner](https://google.github.io/osv-scanner/installation/) | Vulnerable dependencies | Sends names and versions of dependencies to osv.dev |
| [pip-audit](https://github.com/pypa/pip-audit#installation) | Vulnerable Python dependencies | Sends them to pypi.org |
| npm audit | Vulnerable npm dependencies | Sends them to your npm registry |

They work on a copy without the repo's own ignore files and scanner settings, with a time limit. A result is only a lead that a finder checks in the code. An advisory that no scanner reported, such as a CVE that a model remembers, is marked as not looked up.

### Probes

A probe is a small script that measures whether a finding is real, such as how the time of a regex grows. Probes are off unless you ask for them ("with local probes"). One agent writes them after the refutation. They run on a disposable copy of the repo, with limits on time and memory and without your environment variables. The report lists what was measured apart from what was only read, and how to repeat it.

Probes run code of the assessed repo on your machine. On Linux they are cut off from the network, from changing other files and from other processes, when the system allows it; elsewhere they are not, and you are asked first. **This is no sandbox:** the code can read what you can read. When you do not trust the repo, run the assessment in a container or virtual machine. Production and third-party systems are never tested, also not on request; only packages that the repo pins, and what these need, are fetched from the public registries. Details are in [docs/formats.md](docs/formats.md#probes).

### Size

The number of agents follows from the size of the repo:

| Agents | Number |
|---|---|
| Mapper | 1 |
| Finders | 10 (9 without any AI component), or up to 20 when a perspective has more than 150 items of application code |
| Refuters | 1 for every 8 weaknesses, at most 8 |
| Gap search, only when something was left unchecked | up to 3 finders and 2 refuters in each of at most 2 rounds |
| Prober | 1 when you turned probes on |
| Known-finding checkers | 1 for every 12 open findings of earlier assessments, at most 4 |
| Rater | 1 |
| Decision matcher | 1 when the profile names a usable decision document |

So a run takes 10 to 21 agents in most repos when the finders check everything, at most 41 in a large one, up to 4 more for known findings, and 1 more for probes. Whatever is still unchecked after that is listed.

The agents read the plugin's reference files and the assessed repo. If either lies outside the folder you started Claude Code in, Claude Code may ask for permission to read it. Starting it with `--add-dir <folder>` avoids the question.

The formats of the findings file and the other files are described in [docs/formats.md](docs/formats.md).

## Tests

```
node --test tests/*.test.mjs
```

This runs everything without a model or tokens, and needs only Node.js 20 or later and Python 3.9 or later. GitHub Actions runs it on every pull request, with Node.js 20 and Python 3.9. The tests run the real scripts and the real workflow script; `tests/harness.mjs` replaces only the agents, with scripted answers, and `tests/scripts.py` keeps Python loaded between calls to save time. They check the findings file and the report, not prompts or internals.

A new test calls `assess()` with a sample repo and an answer for each agent, then checks `findings` and `report`. `reports` answers for the first finder of resource exhaustion, `finders` for several finders by ID, those of the gap search (`injection-gap-1`) included; the mapper, the rater and the known-finding checker have default answers, and `ratesByTitle` rates and groups findings by title:

```js
const run = await assess(t, {
  sample: 'quadratic-regex',            // a folder in tests/samples, or files: { 'app.py': '...' }
  agents: { finder: reports(quadraticRegex), refuter: rules('confirmed') },
})
```

`tests/programs.mjs` installs stand-ins for scanners and `gh` that print recorded output; without them, a test sees no installed program but Git. `tests/probing.mjs` runs real probes; a test of what is cut off is skipped where the machine cannot do that. `tests/review.test.mjs` runs the script of a review on small Git repos; the review itself is the work of a model, so no test covers it. `trustCheck()` in the harness does the same for the toolchain mode; its hostile samples stand in strings, name only `example.com` or `.invalid`, and are written to temporary folders, so that opening this repo activates nothing. `tests/history.mjs` helps with a second assessment of the same repo: pass `repo` of the first run to `assess()`.

Code in `tests/samples` is deliberately vulnerable. Only the tests of probes run it, on a copy with limits.

## Licenses

This repo has no license file yet. One file in it has its own: the [ASVS data](skills/security-assessment/data/asvs/NOTICE.md) is © The OWASP Foundation and licensed under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). A requirement matrix quotes it, so whoever shares one keeps the attribution that stands in it.

## Add a finder

1. Add the perspective to `PASSES` in `skills/security-assessment/scripts/shares.py`, with the number of independent finders, and its task to `PERSPECTIVES` in `workflows/deep-dive.js`.
2. Write its guidance in `skills/security-assessment/references/perspectives/<perspective>.md`.
3. For new inventory items, add rows to the tables in `skills/security-assessment/scripts/items_python.py` (syntax tree) and `items_text.py` (patterns for other languages, with bounded repeats only), or to `FILE_KINDS` in `inventory.py` for whole files. Map each new kind in `PERSPECTIVES_BY_KIND`; an item can belong to several perspectives. When a new kind stands for a whole file or handler, add it to `WIDE_ITEM` in the workflow.
4. Guidance that only some repos need goes into files of its own that the perspective file points to, like `references/ai/` and `references/delivery/`.
5. Guidance for a language or framework goes into `references/code/`, with a row in `guidance.py` that says how to recognise it. Reviews and finders then get it when it fits.
6. When the CWEs of its weaknesses are missing in `KINDS` in the workflow, add them. IDs of findings depend on that table.
7. Add a sample and a test. `tests/inventory-kinds.test.mjs` marks in example code which lines have to be listed.
