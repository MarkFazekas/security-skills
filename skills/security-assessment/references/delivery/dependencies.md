# Dependencies and releases

Two directions: what others put into this project, and what this project puts out.

## What comes in

**Lock file**
- Missing, not in Git, or ignored by the build: `npm install` instead of `npm ci`, `pip install -r` with ranges, `pnpm install --no-frozen-lockfile`, `uv sync` without `--locked`. Follow the command that CI and the container file really run.
- pip checks hashes only with `--require-hashes` or when the file holds them.
- An address in the lock file that is not the usual registry, a Git reference without a commit, a hash that is missing for one entry only.
- For a library without its own deployment, a missing lock file is normal.

**Names**
- `--extra-index-url` in pip: all indexes are equal, and the highest version wins. An internal name can be taken by anyone on PyPI. Sound: one index that serves both, or uv, which stops at the first index that has the name (unless `unsafe-best-match`).
- npm: internal packages without a scope, or a scope without a registry in `.npmrc`.
- A name close to a known one, an unknown package for a trivial task, a new one in the change under review. You cannot look it up here: say so, and name `npm view NAME time repository`, or the page of the project on PyPI.

**Code that runs at installation**
- npm: up to version 11 every dependency may run install scripts. Version 12 blocks them, and Git and tarball addresses too, unless `allowScripts`, `allow-git` or `allow-remote` permit it. `dangerously-allow-all-scripts` takes the protection away. Find out which npm the build uses.
- pnpm: blocked unless `allowBuilds` names the package; `dangerouslyAllowAllBuilds` opens it for all.
- Python: a source package runs code while it is built. `--only-binary :all:` prevents that.
- The project's own `preinstall`, `postinstall`, `prepare` and `setup.py` run on the machine of everybody who installs it.
- `curl ... | sh`, `npx NAME` and `uvx NAME` without a version, and downloads without a hash.

**Fresh releases.** Harmful versions are mostly found within hours or days. A waiting time helps: `minimumReleaseAge` in pnpm (one day by default in current versions), `min-release-age` in npm, `exclude-newer` in uv, or a setting of the update bot. Its absence is hardening advice. An update bot that merges on its own without a waiting time, into a branch that is deployed at once, is more than that.

**Known vulnerabilities** come from a scanner, not from memory. See the rule on `scanner-lead` in your task.

## What goes out

- **Who can publish**: a long-lived registry token in the secrets of the repo, read by every job. Sound: trusted publishing (npm, PyPI, RubyGems) from one workflow and one environment.
- **From what**: a release built on a laptop, from a branch without review, or in a job that restores a cache or runs code of others.
- **Provenance** tells which workflow made a file from which commit: `npm publish` with trusted publishing, `actions/attest-build-provenance`. In the words of SLSA 1.2: level 1, there is provenance; level 2, the build service signs it; level 3, other builds cannot interfere. It helps only when somebody checks it (`gh attestation verify`). Its absence is hardening advice.
- **What is in it**: `.npmignore` or `files` missing, so that `.env`, tests or source maps are published.

## What the repo does not show

| Question | Where |
|---|---|
| Who may publish, is a second factor required, is a trusted publisher set? | npm: the package page, Settings; PyPI: the project, Publishing and Collaborators |
| Are alerts for vulnerable packages on, and what is open? | `gh api repos/OWNER/REPO/dependabot/alerts` |
| Does an internal name exist on the public registry? | `npm view NAME`, `pip index versions NAME` |

Put the command into `uncertainty` of a finding that depends on the answer.

## CWE

CWE-1357 doubtful component, CWE-1395 vulnerable dependency, CWE-494 download without check, CWE-829 code from an untrusted source, CWE-427 search order of indexes, CWE-506 malicious code.

Sources: npm CLI 12 changelog and documentation, pnpm documentation on supply chain security, pip documentation (secure installs, `--extra-index-url`), uv documentation on indexes, npm documentation on trusted publishing and provenance (all read December 2026); SLSA 1.2; OpenSSF OSPS Baseline of 28 August 2026.
