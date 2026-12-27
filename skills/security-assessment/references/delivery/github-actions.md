# GitHub Actions

Fill in this line for each job before you judge it: **who starts it, whose code and text it handles, which secrets and rights it holds, on which machine it runs.** A finding needs an outsider, or someone with fewer rights, on the left and something worth having on the right.

## Who can start it

| Trigger | Who | Holds |
|---|---|---|
| `pull_request` from a fork | anyone | a token that only reads, no secrets. The workflow file itself comes from the pull request |
| `pull_request` from a branch of the repo | people who can write | the secrets of the repo |
| `pull_request_target`, `issue_comment`, `issues`, `discussion`, `workflow_run` | anyone | secrets, and a token that may write. The workflow file comes from the default branch |
| `workflow_dispatch`, `push` | people who can write | everything |

## Code of an outsider with secrets

`pull_request_target`, `issue_comment` or `workflow_run`, together with a step that gets the code of the pull request (`ref: ${{ github.event.pull_request.head.sha }}`, `refs/pull/.../merge`, `gh pr checkout`, `git fetch`, an artifact of its run), and then a step that runs something in that folder. `npm install`, `make`, a linter with a configuration file and a local action (`uses: ./...`) all run code from it.

- Sound: `pull_request` without secrets for the build. A second workflow with `workflow_run` takes only data from it and checks the form of that data.
- No control: a label or a comment such as `/test` as the only condition, when the code can change after somebody approved it. The commit has to be fixed at the approval. Also no control: `if: github.actor == ...` alone.
- `actions/checkout` refuses the code of a fork for `pull_request_target` and `workflow_run` from version 7 on (June 2026), unless `allow-unsafe-pr-checkout: true`. It does not cover the other ways above.
- Since December 2026 a default policy blocks `pull_request_target` in public repos. A repo can allow it, and private repos are not covered, so the pattern stays a finding; the policy belongs into `uncertainty`.
- Without a step that runs the code, `pull_request_target` for labels or comments is fine.

## Text of an outsider in a script

`${{ ... }}` is put into the script before the shell starts. In `run:`, or `script:` of `actions/github-script`, these are written by others: `github.event.issue.title`, `.body`, `github.event.pull_request.title`, `.body`, `.head.ref`, `.head.label`, `github.head_ref`, `github.event.comment.body`, `.review.body`, commit messages, names and e-mail addresses of authors. `inputs.*` counts when people with fewer rights may start the workflow.

- Sound: `env: TITLE: ${{ ... }}` and `"$TITLE"` in the script.
- Lines written to `$GITHUB_ENV`, `$GITHUB_PATH` or `$GITHUB_OUTPUT` from such text set variables for later steps.
- A model that reads such text and holds tools or a token is the same problem: see [agents-tools.md](../ai/agents-tools.md).

## Rights and secrets

- `permissions` missing: the default of the repo applies, which can be write for everything. `write-all`, or rights for the whole workflow that one job needs. Report one finding for each workflow.
- `persist-credentials` left on, and later steps or uploaded artifacts that contain `.git/config`, when code of others runs there.
- `secrets: inherit`, `toJSON(secrets)`, or secrets in `env` of the whole job while actions of others run in it. A secret in a command line, or changed (encoded, cut) before it is printed, is not masked.
- A called workflow can only lower the rights of the caller. `uses: org/repo/.github/workflows/x.yml@main` runs whatever is on that branch then, with what the caller passes on.

## Actions that others can change

`uses: owner/action@v3` or `@main` follows a tag that its owner, or a thief of the account, can move. Sound: the full commit hash, or a lockfile for workflows (`.github/workflows/actions.lock`, generally available since October 2026), which also fixes the actions inside of actions. The lockfile does not cover reusable workflows: they need the hash. Actions of `actions/*` and `github/*` weigh less. One finding for the repo is enough; it is higher where the job holds secrets or releases something. The same holds for `docker://` images and for scripts that a step downloads.

## Cloud access with OIDC

`id-token: write` lets a job ask for cloud rights, and the condition in the cloud decides who gets them. When the condition is in the repo (Terraform, CloudFormation, `trust-policy.json`), check:

- `aud` **and** `sub` are compared. `repo:org/*`, `repo:org/repo:*` or `StringLike` with a wildcard gives the role to every branch and pull request.
- Sound: a fixed branch or `environment:<name>`; for repos that began after 15 July 2026 the `sub` holds the numbers of owner and repo as well.
- `id-token: write` for a whole workflow that also runs code of others.

A long-lived cloud key where OIDC is possible is hardening advice, or more when many people can read it.

## Caches, artifacts, runners

- **Artifacts** of a run that an outsider can start are untrusted data: `workflow_run` that unpacks them over its own files or runs them.
- **Caches**: a run for a pull request cannot write into the cache of the default branch. Since June 2026, `pull_request_target`, `issue_comment` and `workflow_run` only read it, unless the job sets `cache-mode: write`. A release job that restores a cache still trusts every workflow that can write it.
- **Self-hosted runners** for a public repo, or for `pull_request` of people who may only read: one run can leave something behind for the next, and reaches the network around it. Sound: a new machine for each job.

## What only GitHub shows

A workflow with `environment: production` proves no approval. Report such a finding at the workflow line that depends on it, and put the matching command into `uncertainty`:

| Question | Command, or place in the settings |
|---|---|
| Who must review before a merge? | `gh api repos/OWNER/REPO/rules/branches/main` and `gh api repos/OWNER/REPO/branches/main/protection` |
| Does an environment need approval, and may people approve their own run? | `gh api repos/OWNER/REPO/environments/NAME`: `required_reviewers`, `prevent_self_review`, branches; Settings, Environments for administrators who may bypass it |
| Default rights of the token; may workflows approve pull requests? | `gh api repos/OWNER/REPO/actions/permissions/workflow` |
| Which actions are allowed, and is a hash required? | `gh api repos/OWNER/REPO/actions/permissions` |
| Is `pull_request_target` blocked? | `gh api repos/OWNER/REPO/actions/policies` |
| Which runs from forks wait for approval? | `gh api repos/OWNER/REPO/actions/permissions/fork-pr-contributor-approval` |
| Which secrets are there, and for which environment? | `gh secret list`, `gh secret list --env NAME` (names only) |

Sources: GitHub documentation, "Secure use reference", "Securely using pull_request_target", "Workflow dependency lockfiles", "Dependency caching", "OpenID Connect", "Deployments and environments", REST API (all read December 2026); changelog of `actions/checkout` 7.0.0; OpenSSF Scorecard checks (read December 2026).
