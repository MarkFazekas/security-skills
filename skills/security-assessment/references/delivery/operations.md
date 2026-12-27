# Operations

Something goes wrong. Who notices, who can stop it, and what is left afterwards? Look for the answers in the code, workflows, configuration and documents. No scores and no list of everything that could be better: report a gap when you can say what would go unnoticed or be lost.

**A missing document, alert, policy or restore test is by itself low at most.** It is more only when the code shows harm that it makes worse, and then the finding is that harm.

## Events and alerts

- Write down the events of this application that matter: failed and unusual logins, changes of rights, administration, payments, exports, deletions, use of an API key. Which of them leave a record with who, what, when and the result?
- A record that only stays on a container that is thrown away, or that the attacker can change with the same rights
- Errors that end in `except: pass`, `catch {}` or a log line that nobody gets. Look above all at jobs, webhooks and queues: what happens after the last attempt?
- Log lines that others can forge with line breaks, and secrets or personal data in them: see [privacy.md](../privacy.md)
- Signs that alerts exist: a rule file (`alerts.yml`, Alertmanager, Terraform for monitors), a call to a service for on-call duty, a notice when a workflow fails (`if: failure()`)

## Backups

- Which data exists only here? Find the database, uploads and secrets, and for each a backup in the repo (`pg_dump`, a snapshot policy, `backup_retention_period`) or a service that makes one.
- A restore that was tried once: a script, a document with a date, a scheduled test. A backup that nobody restored is a hope.
- A backup in the same account, with the same credentials, or in a folder that the application can delete
- Backups that keep what a user asked to delete; how long?
- Migrations that delete columns or tables in the same release that stops using them

## Review and release

- Can one person bring a change into production alone? Follow the way: push to the main branch, the deploying workflow, the environment. `CODEOWNERS` has an effect only when the rules of the branch require it.
- A deployment that does not wait for the tests (`needs:` is missing), or that runs on every push of any branch
- The way back: is the last version still there and how is it started? A deployment of `latest` has no last version.
- Two deployments at the same time (`concurrency:` is missing) where the order matters
- Settings that only differ between test and production by hand

## Reports from outside

A `SECURITY.md` or another way to report a weakness in private. Its absence is info, or low for software that others install.

## What the repo does not show

Where the answer lies outside, say so in `uncertainty`, with the place to look:

| Question | Where |
|---|---|
| Must a second person approve a merge? | `gh api repos/OWNER/REPO/rules/branches/main`, `gh api repos/OWNER/REPO/branches/main/protection` |
| Must a second person approve a deployment? | `gh api repos/OWNER/REPO/environments/NAME`: `required_reviewers`, `prevent_self_review` |
| Are backups made, and how old is the last one? | The provider, such as `aws rds describe-db-instances --query 'DBInstances[].[DBInstanceIdentifier,BackupRetentionPeriod,LatestRestorableTime]'`; the console of a hosted database |
| Did somebody restore one? | Ask the people who run it for the date and the result |
| Does an alert reach a person? | The alert rules and receivers of the monitoring service; ask when the last one arrived |
| How long are logs kept, and who reads them? | The settings of the log service |

One finding for each question that matters here, at the line that depends on the answer, such as the deploying workflow. When nothing in the repo depends on it, leave it out.

## CWE

CWE-778 insufficient logging, CWE-223 missing security information, CWE-117 forged log lines, CWE-532 secrets in logs, CWE-755 and CWE-390 error without action, CWE-636 failing open, CWE-284 change without a second person, CWE-489 debug code.

Sources: OWASP Top 10 2025, A09 Security Logging and Alerting Failures; OWASP ASVS 5.0, chapter V16; OpenSSF OSPS Baseline of 28 August 2026 (OSPS-AC-03, OSPS-QA-07, OSPS-VM-03); GitHub documentation on environments and rules (read December 2026).
